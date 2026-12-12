#!/usr/bin/env python3
"""Train the script classifier with character n-gram hashing + LightGBM.

Feature vector: 4096 hashed character 2-3 gram counts (L2 normalised).
Training set: mpsd malicious_pure + powershell_benign + local benign scripts.
mixed_malicious is kept as an external hard set (malware hidden inside benign
code) to measure cross-distribution generalisation.
"""
from __future__ import annotations

import json
import random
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


def decode(data: bytes) -> str | None:
    if not data or len(data) > MAX_FILE_BYTES:
        return None
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


def featurize(text: str) -> np.ndarray:
    from sklearn.feature_extraction.text import HashingVectorizer
    # vectorizer is stateless; reuse one instance per call is heavy, so the
    # caller batches instead. This helper kept for single-file inference.
    vec = HashingVectorizer(analyzer="char", ngram_range=(2, 3), n_features=BUCKETS,
                            alternate_sign=False, norm="l2", lowercase=False)
    return vec.transform([text[:MAX_CHARS]]).toarray()[0].astype(np.float32)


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


def main() -> int:
    import lightgbm as lgb

    random.seed(SEED)
    zip_path = CORPUS / "mpsd.zip"
    if not zip_path.exists():
        print("mpsd.zip missing")
        return 1
    with zipfile.ZipFile(zip_path) as zf:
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
        print(f"mal={len(mal)} ben={len(ben)} mixed={len(mixed)}", flush=True)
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
    print(f"train pool={len(texts)} mal={int(labels.sum())}", flush=True)

    x = batch_features(texts)
    idx = np.arange(len(labels))
    rng = np.random.RandomState(SEED)
    rng.shuffle(idx)
    split = int(len(idx) * 0.85)
    train_idx, val_idx = idx[:split], idx[split:]

    params = {
        "objective": "binary",
        "metric": "auc",
        "learning_rate": 0.08,
        "num_leaves": 63,
        "min_data_in_leaf": 10,
        "feature_fraction": 0.9,
        "bagging_fraction": 0.9,
        "bagging_freq": 1,
        "verbosity": -1,
        "seed": SEED,
        "num_threads": 4,
    }
    dtrain = lgb.Dataset(x[train_idx], label=labels[train_idx])
    dval = lgb.Dataset(x[val_idx], label=labels[val_idx], reference=dtrain)
    booster = lgb.train(params, dtrain, num_boost_round=800, valid_sets=[dval],
                        callbacks=[lgb.early_stopping(60, verbose=False), lgb.log_evaluation(100)])

    val_scores = booster.predict(x[val_idx].astype(np.float64))
    val_y = labels[val_idx]

    def auc(y: np.ndarray, scores: np.ndarray) -> float:
        order = np.argsort(scores)
        ys = y[order]
        ss = scores[order]
        ranks = np.empty(len(ss), dtype=np.float64)
        i = 0
        while i < len(ss):
            j = i
            while j < len(ss) and ss[j] == ss[i]:
                j += 1
            ranks[i:j] = (i + j - 1) / 2.0 + 1
            i = j
        pos = float(ys.sum())
        neg = float(len(ys) - pos)
        return float((ranks[ys == 1].sum() - pos * (pos + 1) / 2.0) / (pos * neg)) if pos and neg else 0.5

    val_auc = auc(val_y, val_scores)
    neg_scores = np.sort(val_scores[val_y == 0])[::-1]
    allowed = max(1, int(len(neg_scores) * 0.01))
    threshold = float(min(1.0, neg_scores[min(allowed - 1, len(neg_scores) - 1)] + 1e-6))
    tpr = float((val_scores[val_y == 1] >= threshold).mean())

    external = {}
    if mixed_texts:
        xm = batch_features(mixed_texts)
        mixed_scores = booster.predict(xm.astype(np.float64))
        external = {"mixed": {"samples": len(mixed_texts),
                              "tpr_at_threshold": float((mixed_scores >= threshold).mean()),
                              "mean_score": float(mixed_scores.mean())}}

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(OUT_DIR / "script-ngram.txt"))
    onnx_status = "not-exported"
    try:
        from onnxmltools import convert_lightgbm
        from onnxmltools.convert.common.data_types import FloatTensorType
        import onnx
        import onnxruntime as ort

        onnx_model = convert_lightgbm(
            booster, initial_types=[("input", FloatTensorType([None, BUCKETS]))], zipmap=False)
        onnx_path = OUT_DIR / "script-ngram.onnx"
        onnx.save(onnx_model, str(onnx_path))
        sess = ort.InferenceSession(str(onnx_path))
        sample = x[val_idx[:8]]
        outs = sess.run(None, {sess.get_inputs()[0].name: sample})
        probs = None
        for value in outs:
            arr = np.asarray(value)
            if arr.ndim == 2 and arr.shape[1] == 2:
                probs = arr[:, 1]
                break
        ref = booster.predict(sample.astype(np.float64))
        diff = float(np.abs(probs - ref).max()) if probs is not None else -1
        onnx_status = f"ok max_diff={diff:.6g} size={onnx_path.stat().st_size / 1048576:.2f}MB"
    except Exception as exc:  # noqa: BLE001
        onnx_status = f"failed: {exc}"

    metrics = {
        "pool": len(texts),
        "mal": int(labels.sum()),
        "buckets": BUCKETS,
        "max_chars": MAX_CHARS,
        "best_iteration": int(booster.best_iteration or 0),
        "val_auc": val_auc,
        "threshold_fpr_1pct": threshold,
        "val_tpr_at_threshold": tpr,
        "external": external,
        "onnx": onnx_status,
    }
    (OUT_DIR / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(metrics, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
