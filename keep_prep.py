"""Task 2b step 1 (Windows, no TensorFlow): build a compact time-ordered CICIDS2017 sample for the LSTM-AE keep rule.
Benign capped at 150000 rows, each attack class at 40000 rows, random sample (seed 0), then sorted by time.
Writes keep_sample.npz (copy it to the VM). Run from the project folder:  python keep_prep.py"""
from pathlib import Path
import numpy as np, pandas as pd
GROUP = {"BENIGN": "Benign", "DDoS": "DDoS", "PortScan": "PortScan",
         "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS",
         "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
         "Web Attack - Sql Injection": "WebAttack", "Bot": "Other", "Infiltration": "Other"}
CLASSES = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Other"]
DROP = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp", "Label"]
CAPS = {"Benign": 150000}; CAP_ATT = 40000
rng = np.random.default_rng(0)
parts = []
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    df["y"] = df["Label"].astype(str).map(GROUP)
    df["t"] = pd.to_datetime(df["Timestamp"]).astype("int64")
    df = df.drop(columns=[c for c in DROP if c in df.columns])
    parts.append(df); print(f.name, len(df))
data = pd.concat(parts, ignore_index=True); del parts
feats = [c for c in data.columns if c not in ("y", "t")]
sel = []
for c in CLASSES:
    idx = np.flatnonzero((data["y"] == c).to_numpy())
    cap = CAPS.get(c, CAP_ATT)
    sel.append(np.sort(rng.permutation(idx)[:cap]))
sel = np.concatenate(sel)
d = data.iloc[sel].sort_values("t", kind="stable").reset_index(drop=True)
X = d[feats].replace([np.inf, -np.inf], np.nan).fillna(0).to_numpy("float32")
y = d["y"].map({c: i for i, c in enumerate(CLASSES)}).to_numpy("int8")
np.savez_compressed("keep_sample.npz", X=X, y=y, t=d["t"].to_numpy(), feats=np.array(feats), classes=np.array(CLASSES))
print("rows", len(d), "features", len(feats)); print(d["y"].value_counts().to_string())
