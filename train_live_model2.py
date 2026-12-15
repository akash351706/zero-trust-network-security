"""Retrain the detector on flows recorded with record_live.py (same capture path as the live scorer).
Run in the VM:  ~/score-env/bin/python train_live_model2.py
Keeps the old model as live_model_offline.joblib and writes the new one as live_model.joblib."""
import os, shutil
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier

old = joblib.load("live_model_offline.joblib" if os.path.exists("live_model_offline.joblib") else "live_model.joblib")
feats = old["features"]
df = pd.read_csv("live_flows.csv")
size = df.groupby("Run")["Run"].transform("size")
df = df[size >= 10].reset_index(drop=True)      # ignore failed/tiny recordings
y = (df["Label"] == "Attack").astype(int).values
print("flows:", len(df), " benign:", int((y == 0).sum()), " attack:", int((y == 1).sum()))
print(df.groupby(["Label", "Run"]).size().to_string())
X = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")

# hold out the LAST 30% (by time) of every run, so the test part comes later than the training part
test = np.zeros(len(df), dtype=bool)
for run, g in df.groupby("Run"):
    g = g.sort_values("Time")
    test[g.index[int(0.7 * len(g)):]] = True
rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3,
                            n_jobs=2, random_state=0, class_weight="balanced")
rf.fit(X[~test], y[~test])
p = rf.predict_proba(X[test])[:, 1]
yt = y[test]
print(f"later part of each run: benign flows={int((yt==0).sum())}  mean p={p[yt==0].mean():.3f}  max p={p[yt==0].max():.3f}"
      f"   |  attack flows={int((yt==1).sum())}  mean p={p[yt==1].mean():.3f}  min p={p[yt==1].min():.3f}")
runs = df["Run"].values
for r in sorted(set(runs[test])):
    m = (runs[test] == r)
    print(f"   {df.loc[test & (runs == r), 'Label'].iloc[0]:6s} {r:15s} flows={int(m.sum()):5d}  mean p={p[m].mean():.3f}  min p={p[m].min():.3f}  max p={p[m].max():.3f}")
print("false alarm at 0.5:", round(float((p[yt == 0] >= 0.5).mean()), 4), " recall at 0.5:", round(float((p[yt == 1] >= 0.5).mean()), 4))

rf.fit(X, y)                                   # final model uses all recorded flows
if os.path.exists("live_model.joblib") and not os.path.exists("live_model_offline.joblib"):
    shutil.move("live_model.joblib", "live_model_offline.joblib")
joblib.dump({"model": rf, "features": feats}, "live_model.joblib", compress=3)
print("saved new live_model.joblib (old one kept as live_model_offline.joblib)")