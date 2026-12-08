import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
warnings.filterwarnings("ignore")

GROUP = {"BENIGN": "Benign", "DDoS": "DDoS", "PortScan": "PortScan",
         "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS",
         "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
         "Web Attack - Sql Injection": "WebAttack",
         "Bot": "Other", "Infiltration": "Other"}
CLASSES = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Other"]
DROP = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp"]
CAP, TREES = 40000, 100

t0 = time.time()
parts = []
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    sp = pd.read_pickle(Path("data/splits") / (f.stem + "_split.pkl"))["split"]
    df["split"] = sp.values
    df = df[df["split"].isin(["train", "val", "test"])]
    df["y"] = df["Label"].astype(str).map(GROUP)
    df = df.drop(columns=[c for c in DROP if c in df.columns] + ["Label"])
    parts.append(df)
data = pd.concat(parts, ignore_index=True); del parts
feats = [c for c in data.columns if c not in ("split", "y")]
print(f"rows {len(data):,}  features {len(feats)}  ({time.time()-t0:.0f} s)")

train = data[data.split == "train"]
rng = np.random.default_rng(42)
keep = np.concatenate([rng.permutation(np.flatnonzero((train["y"] == c).to_numpy()))[:CAP] for c in CLASSES])
train = train.iloc[np.sort(keep)]
print("training rows per class (capped):", train["y"].value_counts().to_dict())
rf = RandomForestClassifier(n_estimators=TREES, max_depth=20, random_state=42, n_jobs=-1)
rf.fit(train[feats].to_numpy(), train["y"])
print(f"trained ({time.time()-t0:.0f} s)")

out = []
for name in ["val", "test"]:
    d = data[data.split == name]
    pred = rf.predict(d[feats].to_numpy())
    mf1 = f1_score(d["y"], pred, labels=CLASSES, average="macro")
    benign = d["y"] == "Benign"
    fpr = (pred[benign.to_numpy()] != "Benign").mean()
    out.append(f"\n=== {name.upper()}  rows={len(d):,}  macro-F1={mf1:.4f}  false-alarm rate on benign={fpr:.4f}")
    out.append(classification_report(d["y"], pred, labels=CLASSES, zero_division=0, digits=4))
    if name == "test":
        out.append("Confusion matrix (rows=true, cols=pred, order " + str(CLASSES) + "):\n" +
                   str(confusion_matrix(d["y"], pred, labels=CLASSES)))
text = "\n".join(out) + f"\n\nDone in {time.time()-t0:.0f} s"
print(text)
Path("results_part3_rf.txt").write_text(text, encoding="utf-8")