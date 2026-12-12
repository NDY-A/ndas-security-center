import csv
import os

import numpy as np
import onnxruntime as ort

MODEL = r"E:\My_Project\Aegis\ml\model\pe-ml.onnx"
DATA = r"E:\My_Project\Aegis\ml\data"

sess = ort.InferenceSession(MODEL, providers=["CPUExecutionProvider"])
inp = sess.get_inputs()[0].name
nfeat = sess.get_inputs()[0].shape[-1]


def load(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        r = csv.reader(f)
        next(r)
        for row in r:
            if len(row) >= 115:
                rows.append((row[1], int(row[0]), [float(x) for x in row[2:2 + nfeat]]))
    return rows


def score(rows):
    x = np.array([r[2] for r in rows], dtype=np.float32)
    outs = sess.run(None, {inp: x})
    for value in outs:
        arr = np.asarray(value)
        if arr.ndim == 2 and arr.shape[1] == 2:
            return arr[:, 1]
    raise SystemExit("no prob output")


new = load(os.path.join(DATA, "malware-silverfox-dingtalk-20261212.csv"))
print("== new samples ==")
s = score(new)
for (path, label, _), prob in zip(new, s):
    print(f"  P(mal)={prob:.4f}  {os.path.basename(path)}")

fp = load(os.path.join(DATA, "fp-test-20261207.csv"))
sfp = score(fp)
print(f"== fp-test benign holdout: n={len(sfp)} fp@0.90={(sfp >= 0.90).mean():.4f} "
      f"fp@0.75={(sfp >= 0.75).mean():.4f} max={sfp.max():.3f}")

mr = load(os.path.join(DATA, "malware-real.csv"))
smr = score(mr)
print(f"== malware-real holdout: n={len(smr)} hit@0.90={(smr >= 0.90).mean() * len(smr):.0f}/"
      f"{len(smr)} ({ (smr >= 0.90).mean():.3f}) mean={smr.mean():.3f}")
