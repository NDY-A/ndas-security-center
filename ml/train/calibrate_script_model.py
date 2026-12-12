"""Calibrate product thresholds and export a compact JSON of the script model.

Uses onnxruntime for scoring (the LightGBM DLL keeps getting locked by AV on
this host) and parses the LightGBM text model for the C#-friendly export.
"""

import json
import random
import re
import zipfile
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ML_ROOT = HERE.parent
CORPUS = ML_ROOT / "data" / "script-corpus"
OUT_DIR = ML_ROOT / "model" / "script-ngram"
SEED = 20261114
BUCKETS = 4096
MAX_CHARS = 8192
MAX_FILE_BYTES = 256 * 1024
WHITESPACE_RUN = re.compile(r"\s\s+")


def decode(data: bytes) -> str | None:
    if not data or len(data) > MAX_FILE_BYTES:
        return None
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


def batch_features(texts: list[str]) -> np.ndarray:
    from sklearn.feature_extraction.text import HashingVectorizer
    vec = HashingVectorizer(analyzer="char", ngram_range=(2, 3), n_features=BUCKETS,
                            alternate_sign=False, norm="l2", lowercase=False)
    return vec.transform([t[:MAX_CHARS] for t in texts]).toarray().astype(np.float32)


def load_zip_texts(zf: zipfile.ZipFile, names: list[str]) -> list[str]:
    out = []
    for name in names:
        text = decode(zf.read(name))
        if text and text.strip():
            out.append(text)
    return out


def parse_text_model(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    trees = []
    current = None
    section = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Tree="):
            if current:
                trees.append(current)
            current = {"header": {}, "arrays": {}}
            section = "header"
            continue
        if current is None:
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in {"num_leaves", "num_cat"}:
            current["header"][key] = int(value)
        elif key in {"split_feature", "decision_type", "left_child", "right_child"}:
            current["arrays"][key] = value.split()
        elif key in {"threshold", "leaf_value"}:
            current["arrays"][key] = [float(v) for v in value.split()]
    if current:
        trees.append(current)

    result = []
    for tree in trees:
        arrays = tree["arrays"]
        features = [int(v) for v in arrays["split_feature"]]
        thresholds = arrays["threshold"]
        decisions = [int(v) for v in arrays["decision_type"]]
        left = [int(v) for v in arrays["left_child"]]
        right = [int(v) for v in arrays["right_child"]]
        leaves = arrays["leaf_value"]

        def build(index: int):
            feature = features[index]
            node = {
                "split_feature": feature,
                "threshold": thresholds[index],
                "default_left": bool(decisions[index] & 2),
            }
            for side, child in (("left", left[index]), ("right", right[index])):
                if child < 0:
                    node[side] = {"leaf_value": leaves[~child]}
                else:
                    node[side] = build(child)
            return node

        result.append(build(0))
    return result


def evaluate(tree: dict, features: np.ndarray) -> float:
    node = tree
    while "leaf_value" not in node:
        node = node["left"] if features[node["split_feature"]] <= node["threshold"] else node["right"]
    return node["leaf_value"]


def predict(trees: list[dict], features: np.ndarray) -> float:
    raw = sum(evaluate(tree, features) for tree in trees)
    return float(1.0 / (1.0 + np.exp(-raw)))


def main() -> int:
    import onnxruntime as ort

    random.seed(SEED)
    with zipfile.ZipFile(CORPUS / "mpsd.zip") as zf:
        names = zf.namelist()
        mal = [n for n in names if "malicious_pure/" in n and n.endswith(".ps1")]
        ben = [n for n in names if "powershell_benign_dataset/" in n and n.endswith(".ps1")]
        mixed = [n for n in names if "mixed_malicious/" in n and n.endswith(".ps1")]
        if len(mal) > 4200:
            mal = random.sample(mal, 4200)
        if len(ben) > 4200:
            ben = random.sample(ben, 4200)
        if len(mixed) > 800:
            mixed = random.sample(mixed, 800)
        mal_texts = load_zip_texts(zf, mal)
        ben_texts = load_zip_texts(zf, ben)
        mixed_texts = load_zip_texts(zf, mixed)

    local_malware = []
    local_mal_dir = CORPUS / "local-malware"
    if local_mal_dir.is_dir():
        for path in sorted(local_mal_dir.rglob("*")):
            if path.suffix.lower() in {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".py"}:
                text = decode(path.read_bytes())
                if text and text.strip():
                    local_malware.append(text)
                    print(f"local-malware: {path.name}", flush=True)

    local_benign = []
    local_ben_dir = CORPUS / "local-benign"
    if local_ben_dir.is_dir():
        for path in sorted(local_ben_dir.rglob("*")):
            if path.suffix.lower() in {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".wsf"}:
                text = decode(path.read_bytes())
                if text and text.strip():
                    local_benign.append(text)
                    print(f"local-benign: {path.name}", flush=True)

    for root in (Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"),):
        for path in root.rglob("*"):
            if path.suffix.lower() in {".ps1", ".psm1"}:
                try:
                    text = decode(path.read_bytes())
                except OSError:
                    continue
                if text and text.strip():
                    local_benign.append(text)
                    if len(local_benign) >= 400:
                        break
        if len(local_benign) >= 400:
            break

    texts = mal_texts + local_malware + ben_texts + local_benign
    labels = np.array([1] * (len(mal_texts) + len(local_malware)) + [0] * (len(ben_texts) + len(local_benign)), dtype=np.int32)
    x = batch_features(texts)
    idx = np.arange(len(labels))
    rng = np.random.RandomState(SEED)
    rng.shuffle(idx)
    split = int(len(idx) * 0.85)
    val_idx = idx[split:]

    session = ort.InferenceSession(str(OUT_DIR / "script-ngram.onnx"), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name

    def score(batch: np.ndarray) -> np.ndarray:
        outputs = session.run(None, {input_name: batch})
        for value in outputs:
            arr = np.asarray(value)
            if arr.ndim == 2 and arr.shape[1] == 2:
                return arr[:, 1].astype(np.float64)
        raise SystemExit("no probability output")

    val_scores = score(x[val_idx])
    val_y = labels[val_idx]
    mixed_scores = score(batch_features(mixed_texts)) if mixed_texts else np.array([])

    print("val samples=%d (mal=%d) mixed=%d" % (len(val_scores), int(val_y.sum()), len(mixed_scores)))
    print("threshold   val_TPR  val_FPR  mixed_TPR")
    for threshold in (0.3, 0.5, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99):
        tpr = float((val_scores[val_y == 1] >= threshold).mean())
        fpr = float((val_scores[val_y == 0] >= threshold).mean())
        mtpr = float((mixed_scores >= threshold).mean()) if len(mixed_scores) else float("nan")
        print("%9.2f  %7.3f  %7.4f  %9.3f" % (threshold, tpr, fpr, mtpr))

    trees = parse_text_model(OUT_DIR / "script-ngram.txt")
    manual = np.array([predict(trees, row.astype(np.float64)) for row in x[val_idx[:200]]])
    diff = float(np.max(np.abs(manual - val_scores[:200])))
    print("python tree evaluator vs onnx max diff: %.3g" % diff)

    export = {
        "engine": "ndas-script-ngram",
        "version": "2026-12-12",
        "buckets": BUCKETS,
        "max_chars": MAX_CHARS,
        "max_file_bytes": MAX_FILE_BYTES,
        "trees": trees,
    }
    out_path = ML_ROOT.parent / "data" / "seed" / "ml" / "script-ngram.json"
    out_path.write_text(json.dumps(export, separators=(",", ":")), encoding="utf-8")
    print("exported", out_path, out_path.stat().st_size, "bytes,", len(trees), "trees")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
