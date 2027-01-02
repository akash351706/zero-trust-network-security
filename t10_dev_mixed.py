"""Development check of the "every flow counts" rule on OLD recordings (Task 9 and N1). Not a test result."""
import sys, types, numpy as np, pandas as pd
sys.path.insert(0,'.')
import zt_engine
zt_engine.time = types.SimpleNamespace(monotonic=lambda: 0.0)
from zt_engine import TrustEngine

def feed_of(ps, mixed):
    if mixed:   # every flow counts; below 0.5 counts as a normal flow (0.0)
        if len(ps) > 50: ps = ps[np.linspace(0, len(ps)-1, 50).astype(int)]
        return [float(p) if p >= 0.5 else 0.0 for p in ps] or [0.0]
    s = ps[ps >= 0.5]
    if len(s) > 50: s = s[np.linspace(0, len(s)-1, 50).astype(int)]
    return list(s) or [0.0]

def first_block(by, wins, mixed):
    e = TrustEngine(send=False)
    for i, w in enumerate(wins):
        for p in feed_of(by.get(w, np.array([])), mixed):
            if e.update("h", float(p))[1] == "blocked": return i
    return None

for pre in ("t9", "n12"):
    S = pd.read_csv(pre + "_sessions.csv") if pre == "t9" else None
    F = pd.read_csv(pre + "_flows.csv.gz", usecols=lambda c: c in ("session","window","Time","p_cal"))
    res = []
    for s, g in F.groupby("session"):
        g = g.sort_values("Time")
        by = {w: x["p_cal"].values for w, x in g.groupby("window")}
        typ = s.split("-")[1]
        cls = "normal" if typ in ("web","admin","backup","flash") else "attack"
        a, b = first_block(by, range(10), False), first_block(by, range(10), True)
        res.append((cls, typ, s, a, b, float((g.p_cal >= 0.5).mean())))
    R = pd.DataFrame(res, columns="cls type session full mixed share".split())
    print("\n==", pre, "sessions", len(R))
    for cls, g in R.groupby("cls"):
        print(cls, "n", len(g), "| current blocks", g.full.notna().sum(), "| mixed blocks", g.mixed.notna().sum())
    print(R.groupby("type").agg(n=("session","size"), cur=("full","count"), mixed=("mixed","count"), share=("share","mean"),
                                cur_w=("full","median"), mix_w=("mixed","median")).round(3).to_string())
    both = R.dropna(subset=["full","mixed"]); both = both[both.cls=="attack"]
    print("attack windows later with mixed:", int((both.mixed > both.full).sum()), "of", len(both), "| earlier:", int((both.mixed < both.full).sum()))
