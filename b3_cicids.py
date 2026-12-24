"""Task 2a - B3 baseline on CICIDS2017: the Phase 1 weighted trust formula, uncalibrated.
B3: T = 1 - [0.55*y_hat + 0.40*sigmoid(s) + 0.05*D]   (D = 0: no drift monitor in the data path, stated as a limit)
y_hat = 1 - P(Benign) from the RF; s = Isolation Forest anomaly score (higher = more anomalous).
Same split, same RF/IF recipe as part4_trust.py. Block rule for B3: T < THR.
Threshold rules fixed BEFORE running: THR_A = 0.5 (same as B2); THR_B = best F1 on VAL only (grid 0.30..0.70), then applied to TEST.
Writes results_part11_b3.txt. Run from the project folder:  python b3_cicids.py"""
import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import roc_auc_score, brier_score_loss, f1_score
warnings.filterwarnings("ignore")
GROUP = {"BENIGN": "Benign", "DDoS": "DDoS", "PortScan": "PortScan",
         "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS",
         "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
         "Web Attack - Sql Injection": "WebAttack", "Bot": "Other", "Infiltration": "Other"}
CLASSES = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Other"]
DROP = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp", "Label"]
CAP, TREES = 40000, 100
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))
parts = []
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    df["split"] = pd.read_pickle(Path("data/splits") / (f.stem + "_split.pkl"))["split"].values
    df = df[df["split"].isin(["train", "val", "test"])].copy()
    df["y"] = df["Label"].astype(str).map(GROUP)
    df["Time"] = df["Timestamp"]
    df = df.drop(columns=[c for c in DROP if c in df.columns])
    parts.append(df)
data = pd.concat(parts, ignore_index=True); del parts
feats = [c for c in data.columns if c not in ["split", "y", "Time"]]
tr = data[data.split == "train"]
rng = np.random.default_rng(42)
keep = np.concatenate([rng.permutation(np.flatnonzero((tr["y"] == c).to_numpy()))[:CAP] for c in CLASSES])
tr = tr.iloc[np.sort(keep)].reset_index(drop=True)
Xtr, ytr = tr[feats].to_numpy(), tr["y"].to_numpy()
rf = RandomForestClassifier(n_estimators=TREES, max_depth=20, random_state=42, n_jobs=-1).fit(Xtr, ytr)
iso = IsolationForest(n_estimators=100, random_state=42, n_jobs=-1).fit(Xtr[ytr == "Benign"])
ib = list(rf.classes_).index("Benign")
def b3(d):
    X = d[feats].to_numpy()
    yhat = 1.0 - rf.predict_proba(X)[:, ib]
    s = -iso.score_samples(X)
    sig = 1.0 / (1.0 + np.exp(-s))
    return 1.0 - (0.55 * yhat + 0.40 * sig + 0.05 * 0.0), yhat, sig
V = data[data.split == "val"]; T = data[data.split == "test"]
Tv, yh_v, sg_v = b3(V); Tt, yh_t, sg_t = b3(T)
yv = (V["y"] != "Benign").to_numpy().astype(int); yt = (T["y"] != "Benign").to_numpy().astype(int)
say(f"B3 baseline on CICIDS2017 (val {len(V):,} flows, test {len(T):,} flows)")
say(f"Isolation-Forest sigmoid range on test: min {sg_t.min():.3f} max {sg_t.max():.3f} (5-95 pct {np.percentile(sg_t,5):.3f}-{np.percentile(sg_t,95):.3f})")
say(f"AUROC test of attack score (1 - T): {roc_auc_score(yt, 1 - Tt):.4f}   Brier of (1-T) as probability: {brier_score_loss(yt, 1 - Tt):.4f}")
def rep(name, thr):
    pred = (Tt < thr).astype(int)
    fa = pred[yt == 0].mean()
    say(f"{name}: thr {thr:.2f} | test F1 {f1_score(yt, pred):.4f} | false-alarm rate {fa:.4f} | attack flagged {pred[yt==1].mean():.4f}")
rep("THR_A fixed 0.5", 0.5)
best = max(np.arange(0.30, 0.7001, 0.05), key=lambda t: f1_score(yv, (Tv < t).astype(int)))
rep("THR_B best on val only", best)
say("Per traffic type, fraction flagged at THR_A (test):")
pred = (Tt < 0.5)
tab = pd.DataFrame({"flagged": pred, "y": T["y"].to_numpy()}).groupby("y")["flagged"].agg(["mean", "size"]).reindex(CLASSES)
tab.columns = ["fraction flagged", "flows"]; say(tab.round(4).to_string())
say("Limits: D = 0 (no drift monitor in this data path); RF/IF trained on a class-capped train sample (40k per class); B3 is uncalibrated by definition.")
say(f"Done in {time.time()-t0:.0f} s")
Path("results_part11_b3.txt").write_text("\n".join(log), encoding="utf-8")
