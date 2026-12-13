"""Train the live detector on testbed flows and save it to live_model.joblib.
Run inside the VM:  ~/score-env/bin/python train_live_model.py"""
import time
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier

t0 = time.time()
df = pd.read_csv("data_testbed/flows.csv")
meta = ["SrcIP", "DstIP", "SrcPort", "Time", "Label", "Orig", "Session"]
feats = [c for c in df.columns if c not in meta]
print(len(feats), "features,", len(df), "flows")
print(df["Label"].value_counts())

y = (df["Label"].astype(str).str.lower() != "benign").astype(int)
print("attack share:", round(float(y.mean()), 3))
if y.sum() == 0 or y.sum() == len(y):
    raise SystemExit("Label names look wrong - send me the table above.")

X = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")

sess = df["Session"].unique()
np.random.RandomState(0).shuffle(sess)
train_sessions = set(sess[: int(0.7 * len(sess))])
m = df["Session"].isin(train_sessions).values

rf = RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_leaf=5,
                            n_jobs=2, random_state=0, class_weight="balanced")
rf.fit(X[m], y[m])
p = rf.predict_proba(X[~m])[:, 1]
yt = y[~m].values
print("unseen sessions: benign false alarm", round(float((p[yt == 0] >= 0.5).mean()), 4),
      " attack recall", round(float((p[yt == 1] >= 0.5).mean()), 4))

joblib.dump({"model": rf, "features": feats}, "live_model.joblib", compress=3)
print("saved live_model.joblib in", round(time.time() - t0), "seconds")
