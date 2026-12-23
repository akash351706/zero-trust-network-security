import math, joblib, numpy as np, pandas as pd
d = joblib.load("live_model.joblib")
m, feats = d["model"], d["features"]
df = pd.read_csv("live_flows.csv")
tag = df.columns[-1]
cls = [str(c).lower() for c in m.classes_]
pos = [i for i, c in enumerate(cls) if c in ("1", "attack", "true")][0]
names = {"Benign-114734": "clean", "Benign-115415": "moderate 100ms/5%", "Benign-120055": "heavy 300ms/20%"}
print("condition | n | mean | max | q95 | q99 | conformal thr a=0.05 | a=0.01 | over0.5 | over0.9")
for b, name in names.items():
    s = df[df[tag] == b]
    X = s[feats].replace([np.inf, -np.inf], np.nan).fillna(0)
    p = np.sort(m.predict_proba(X)[:, pos])
    n = len(p)
    def thr(a):
        k = min(n, math.ceil((n + 1) * (1 - a)))
        return p[k - 1]
    print(f"{name} | {n} | {p.mean():.3f} | {p.max():.3f} | {np.quantile(p,0.95):.3f} | {np.quantile(p,0.99):.3f} | {thr(0.05):.3f} | {thr(0.01):.3f} | {(p>0.5).mean():.3f} | {(p>0.9).mean():.3f}")
