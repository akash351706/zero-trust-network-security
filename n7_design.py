"""Task 7: N2 design. Grid search on the CICIDS2017 validation split (p_cal). The test split is not used.
Run in the repo folder:  python n7_design.py      writes n7_design_grid.csv"""
import itertools
from collections import deque
import numpy as np, pandas as pd

GRID = dict(k=[1, 2, 3, 4, 5], W=[10, 20, 40], tau=[0.2, 0.3, 0.4, 0.5], ld=[0.5, 0.7, 0.85, 0.95], lu=[0.95, 0.98])
FB_BUDGET, F_BUDGET = 0.001, 0.10          # written in task7_prereg.md before the search
CURRENT = (3, 20, 0.4, 0.85, 0.98)


def first_block(ps, k, W, tau, ld, lu):
    """Number of scores fed before the block (same rule as zt_engine), or None."""
    te, h = 1.0, deque(maxlen=W)
    for i, p in enumerate(ps):
        t = 1 - p
        lam = ld if t < te else lu
        te = lam * te + (1 - lam) * t
        h.append(p >= 0.9)
        if te < tau and sum(h) >= k:
            return i + 1
    return None


def f_formula(k, W, tau, ld, lu, ta=0.01, tb=1.0):
    """Largest never-blocked attack share by the formula: max of the trust part and the gate part."""
    m = np.arange(1, 13)[:, None]
    r = np.arange(0, 400)[None, :]
    x = (tb * (1 - lu ** r) + ta * (1 - ld ** m) * lu ** r) / (1 - ld ** m * lu ** r)
    y = ta + (x - ta) * ld ** m
    return max(float(np.where(y >= tau, m / (m + r), 0.0).max()), (k - 1) / W)


d = pd.read_pickle("data/scores/scores_valtest.pkl").sort_values("Time", kind="stable")
val = d[d.split == "val"].assign(attack=lambda x: x.y != "Benign")
share = val.groupby("SrcIP").attack.mean()
benign = set(share.index[share < 0.5])
strong = val[(val.p_cal >= 0.5) & val.SrcIP.isin(benign)]
seqs = [g.p_cal.to_numpy() for _, g in strong.groupby("SrcIP", sort=False)]
print(f"val flows {len(val)}, sources {len(share)}, benign sources {len(benign)}, "
      f"benign sources with any flow p>=0.5: {len(seqs)} ({len(strong)} flows)")

rows = []
for k, W, tau, ld, lu in itertools.product(*GRID.values()):
    fb = sum(first_block(s, k, W, tau, ld, lu) is not None for s in seqs)
    rows.append(dict(k=k, W=W, tau=tau, ld=ld, lu=lu, fb_sources=fb, fb_share=fb / len(benign),
                     leak_steps=first_block([0.99] * 2000, k, W, tau, ld, lu), f_formula=f_formula(k, W, tau, ld, lu)))
G = pd.DataFrame(rows)
G.to_csv("n7_design_grid.csv", index=False)

cur = G[(G.k == 3) & (G.W == 20) & (G.tau == 0.4) & (G.ld == 0.85) & (G.lu == 0.98)].iloc[0]
both = G[(G.fb_share <= FB_BUDGET) & (G.f_formula <= F_BUDGET)]
print(f"settings {len(G)}, meeting both budgets: {len(both)}")
print(f"min wrongly blocked among f<={F_BUDGET}: {G[G.f_formula <= F_BUDGET].fb_sources.min()}, "
      f"budget allows {int(FB_BUDGET * len(benign))}")
print(f"min f within the false-block budget: {G[G.fb_share <= FB_BUDGET].f_formula.min()}")
print("current engine:", cur.to_dict())

# AFTER seeing that no setting meets both budgets (exploratory, post hoc): keep false blocks no worse than current
R = G[G.fb_sources <= cur.fb_sources].assign(
    dist=lambda x: sum((x[c] != v).astype(int) for c, v in zip(["k", "W", "tau", "ld", "lu"], CURRENT)))
best = R.sort_values(["leak_steps", "f_formula", "fb_sources", "dist"], kind="stable")
print("relaxed rule, best settings:\n", best.head(8).to_string(index=False))
