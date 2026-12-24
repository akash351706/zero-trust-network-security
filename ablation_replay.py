"""E8 scenario 2b: offline replay of recorded live flows through the three decision engines.
The held-out part (the LAST 30% by time of every run in live_flows.csv) is scored by a model trained ONLY on the first 70%
(same recipe as train_live_model2.py), then fed window by window (2 s) into each engine. No commands are sent.
It counts false limits/blocks on Benign runs and detections on Attack runs, per decision variant.
Limits: the model here is the 70% model, not the deployed model (which saw all flows); held-out parts are short.
Run in the VM, repo folder:   ~/score-env/bin/python ablation_replay.py
Results: ablation_replay_results.csv"""
import types
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
import ablation_engines as A
from zt_engine import TrustEngine

WINDOW, MIN_P, MAX_FEED = 2.0, 0.5, 50
CLOCK = [0.0]
A.time = types.SimpleNamespace(monotonic=lambda: CLOCK[0])      # the threshold engine's hold timer follows replay time

df = pd.read_csv("live_flows.csv")
feats = joblib.load("live_model.joblib")["features"]
size = df.groupby("Run")["Run"].transform("size")
df = df[size >= 10].reset_index(drop=True)
y = (df["Label"] == "Attack").astype(int).values
X = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
test = np.zeros(len(df), dtype=bool)
for run, g in df.groupby("Run"):
    g = g.sort_values("Time")
    test[g.index[int(0.7 * len(g)):]] = True
rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3, n_jobs=2,
                            random_state=0, class_weight="balanced")
rf.fit(X[~test], y[~test])
df["p"] = np.nan
df.loc[test, "p"] = rf.predict_proba(X[test])[:, 1]
te = df[test].copy()
print("held-out flows:", len(te), " benign:", int((te["Label"] == "Benign").sum()), " attack:", int((te["Label"] == "Attack").sum()))
print("Time range of first held-out run:", te["Time"].min(), "to", te["Time"].max(), "(should be seconds)")

ENGINES = {"full": TrustEngine, "nogate": A.NoGateEngine, "threshold": A.ThresholdEngine}
rows = []
for name, E in ENGINES.items():
    for run, g in te.groupby("Run"):
        label = g["Label"].iloc[0]
        for ip, gi in g.groupby("SrcIP"):
            eng = E(send=False)
            gi = gi.sort_values("Time")
            win = ((gi["Time"] - gi["Time"].iloc[0]) // WINDOW).astype(int).values
            nwin = int(win.max()) + 1
            pv = gi["p"].values
            states, first = [], None
            for w in range(nwin):
                CLOCK[0] = w * WINDOW
                ps = pv[win == w]
                strong = ps[ps >= MIN_P]
                if len(strong) > MAX_FEED:
                    strong = strong[np.linspace(0, len(strong) - 1, MAX_FEED).astype(int)]
                feed = list(strong) if len(strong) else [0.0]
                for p in feed:
                    _, st, _ = eng.update(ip, float(p))
                states.append(st)
                if first is None and st in ("limited", "blocked"):
                    first = (w + 1) * WINDOW
            rows.append({"variant": name, "label": label, "run": run, "ip": ip, "windows": nwin,
                         "win_limited": states.count("limited"), "win_blocked": states.count("blocked"),
                         "first_action_s": first if first is not None else ""})
res = pd.DataFrame(rows)
res.to_csv("ablation_replay_results.csv", index=False)
print("\nREPLAY SUMMARY (held-out parts of the recorded live runs)")
print(f"{'variant':10} {'label':7} {'run-ips':>7} {'any_action':>10} {'any_block':>9} {'windows':>8} {'win_limited':>11} {'win_blocked':>11}")
for (v, lab), g in res.groupby(["variant", "label"]):
    print(f"{v:10} {lab:7} {len(g):7d} {int(((g.win_limited + g.win_blocked) > 0).sum()):10d} {int((g.win_blocked > 0).sum()):9d} "
          f"{int(g.windows.sum()):8d} {int(g.win_limited.sum()):11d} {int(g.win_blocked.sum()):11d}")
print("\nsaved to ablation_replay_results.csv")
