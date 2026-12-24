"""Task 2c (VM): live model with a calibration layer and a conformal layer, fitted on data the RF has NOT seen.
Per recorded run (live_flows.csv, runs with >= 10 flows), ordered by time:
  first 70%            -> train the RF (same settings as train_live_model2.py)
  next 15% (cal part)  -> fit isotonic calibration p -> p_cal, and Mondrian conformal thresholds (alpha 0.05 and 0.01)
  last 15% (eval part) -> report calibration (ECE, Brier) and conformal coverage/ambiguity, never used for fitting
Saves live_model.joblib = {model, features, calibrator, q}. The previous live_model.joblib is kept as live_model_full.joblib
(live_model_offline.joblib is left untouched). Writes results_part15_live_calibration.txt.
Run in the VM:  ~/score-env/bin/python train_live_model3.py"""
import os, shutil
import numpy as np, pandas as pd, joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import brier_score_loss
log = []
def say(s=""):
    print(s); log.append(str(s))
feats = joblib.load("live_model_offline.joblib" if os.path.exists("live_model_offline.joblib") else "live_model.joblib")["features"]
df = pd.read_csv("live_flows.csv")
df = df[df.groupby("Run")["Run"].transform("size") >= 10].reset_index(drop=True)
y = (df["Label"] == "Attack").astype(int).values
X = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
part = np.zeros(len(df), dtype=int)               # 0 train, 1 cal, 2 eval
for run, g in df.groupby("Run"):
    g = g.sort_values("Time"); n = len(g)
    part[g.index[int(0.70 * n):int(0.85 * n)]] = 1
    part[g.index[int(0.85 * n):]] = 2
say(f"flows {len(df)}: train {int((part==0).sum())} | cal {int((part==1).sum())} | eval {int((part==2).sum())}")
rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3, n_jobs=2, random_state=0, class_weight="balanced")
rf.fit(X[part == 0], y[part == 0])
p = rf.predict_proba(X)[:, 1]
iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(p[part == 1], y[part == 1])
pc = iso.predict(p)
def qhat(s, a):
    n = len(s); k = int(np.ceil((n + 1) * (1 - a)))
    return np.inf if k > n else float(np.sort(s)[k - 1])
cal = part == 1
q = {}
for a in (0.05, 0.01):
    q[a] = {"ben": qhat(pc[cal & (y == 0)], a),          # benign nonconformity = p_cal
            "att": qhat(1 - pc[cal & (y == 1)], a)}                                                   # attack nonconformity = 1 - p_cal
say("conformal thresholds (calibrated scale): " + str({a: {k: round(v, 4) for k, v in d.items()} for a, d in q.items()}))
ev = part == 2
def ece(pp, yy, bins=10):
    e = 0; idx = np.clip((pp * bins).astype(int), 0, bins - 1)
    for b in range(bins):
        m = idx == b
        if m.any(): e += m.mean() * abs(pp[m].mean() - yy[m].mean())
    return e
say(f"EVAL part (not used for fitting): raw ECE {ece(p[ev], y[ev]):.4f} Brier {brier_score_loss(y[ev], p[ev]):.4f} | calibrated ECE {ece(pc[ev], y[ev]):.4f} Brier {brier_score_loss(y[ev], pc[ev]):.4f}")
for a in (0.05, 0.01):
    in_ben = pc[ev] <= q[a]["ben"]; in_att = (1 - pc[ev]) <= q[a]["att"]
    cov = np.where(y[ev] == 1, in_att, in_ben)
    size = in_ben.astype(int) + in_att.astype(int)
    say(f"alpha {a}: target {1-a:.2f} | coverage {cov.mean():.3f} (benign {cov[y[ev]==0].mean():.3f}, attack {cov[y[ev]==1].mean():.3f}) | ambiguous {np.mean(size==2):.3f} | empty {np.mean(size==0):.3f}")
say("Limits: one recording campaign; runs are not independent so coverage is approximate; eval part is the last 15% of each run (the same hosts and attack tools as training).")
if os.path.exists("live_model.joblib") and not os.path.exists("live_model_full.joblib"):
    shutil.copy("live_model.joblib", "live_model_full.joblib")
joblib.dump({"model": rf, "features": feats, "calibrator": iso, "q": q}, "live_model.joblib", compress=3)
say("saved live_model.joblib (with calibrator and conformal thresholds); old one kept as live_model_full.joblib")
open("results_part15_live_calibration.txt", "w").write("\n".join(log))
