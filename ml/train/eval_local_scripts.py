"""Score script files with the current script-ngram ONNX model."""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ML_ROOT = HERE.parent
MODEL = ML_ROOT / "model" / "script-ngram" / "script-ngram.onnx"
BUCKETS = 4096
MAX_CHARS = 8192


def decode(data: bytes) -> str | None:
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def main() -> int:
    import onnxruntime as ort
    from sklearn.feature_extraction.text import HashingVectorizer

    files = sys.argv[1:]
    if not files:
        files = [str(p) for p in sorted((ML_ROOT / "data" / "script-corpus" / "local-malware").rglob("*.ps1"))]
    vec = HashingVectorizer(analyzer="char", ngram_range=(2, 3), n_features=BUCKETS,
                            alternate_sign=False, norm="l2", lowercase=False)
    sess = ort.InferenceSession(str(MODEL), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    for f in files:
        text = decode(Path(f).read_bytes())
        if text is None:
            print(f"decode-fail  {Path(f).name}")
            continue
        x = vec.transform([text[:MAX_CHARS]]).toarray().astype(np.float32)
        outs = sess.run(None, {input_name: x})
        prob = None
        for value in outs:
            arr = np.asarray(value)
            if arr.ndim == 2 and arr.shape[1] == 2:
                prob = float(arr[0, 1])
                break
        print(f"{prob:.4f}  {Path(f).name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
