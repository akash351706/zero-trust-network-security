import numpy as np, pandas as pd
df = pd.read_csv("live_flows.csv")
tag = df.columns[-1]
col = "Max Packet Length"
names = {"clean": "Benign-114734", "moderate": "Benign-115415", "heavy": "Benign-120055"}
roll, test = {}, {}
for k, b in names.items():
    v = df[df[tag] == b][col].replace([np.inf, -np.inf], np.nan).fillna(0).reset_index(drop=True)
    r = v.rolling(5).median().dropna().reset_index(drop=True)
    h = len(r) // 2
    roll[k], test[k] = r[:h], r[h:]
med = {k: roll[k].median() for k in names}
c1 = np.sqrt(med["clean"] * med["moderate"])
c2 = np.sqrt(med["moderate"] * med["heavy"])
print(f"fit on first half: medians {med}  cuts: clean/moderate {c1:.0f}  moderate/heavy {c2:.0f}")
def est(x):
    return "clean" if x > c1 else ("moderate" if x > c2 else "heavy")
tot = ok = 0
for k in names:
    pred = test[k].map(est)
    acc = (pred == k).mean()
    tot += len(pred); ok += (pred == k).sum()
    print(f"true {k}: windows {len(pred)} | correct {acc:.3f} | " + ", ".join(f"{c}={(pred==c).sum()}" for c in names))
print(f"overall correct on the second halves: {ok/tot:.3f}")
