import joblib, numpy as np, pandas as pd
from scipy.stats import rankdata
feats = joblib.load("live_model.joblib")["features"]
df = pd.read_csv("live_flows.csv")
tag = df.columns[-1]
g = {k: df[df[tag] == b][feats].replace([np.inf, -np.inf], np.nan).fillna(0)
     for k, b in {"clean": "Benign-114734", "moderate": "Benign-115415", "heavy": "Benign-120055"}.items()}
def auc(a, b):
    r = rankdata(np.concatenate([a, b]))
    return (r[:len(a)].sum() - len(a) * (len(a) + 1) / 2) / (len(a) * len(b))
rows = []
for f in feats:
    a, b = g["clean"][f].values, g["heavy"][f].values
    if a.std() + b.std() == 0:
        continue
    rows.append((abs(auc(a, b) - 0.5) * 2, f, np.median(a), np.median(g["moderate"][f].values), np.median(b)))
rows.sort(reverse=True)
print("separation (0=none, 1=perfect) | feature | median clean | median moderate | median heavy")
for s, f, c, m, h in rows[:8]:
    print(f"{s:.2f} | {f} | {c:.4g} | {m:.4g} | {h:.4g}")
