"""Exploratory gate-only replay on the saved Task 9 flows. Rules: gate_only_prereg.md.
    python t9_gate_only.py        -> results_part34_gate_only.txt
"""
import numpy as np, pandas as pd
from scipy.stats import binomtest
import t9_analyze as T
from zt_engine import TrustEngine, K, CONF


class GateOnly(TrustEngine):
    def update(self, ip, p_attack):
        from collections import deque
        h = self.hist.setdefault(ip, deque(maxlen=20))
        h.append(p_attack >= CONF)
        if sum(h) >= K:
            self.state[ip] = "blocked"
        return None, self.state.get(ip, "ok"), None


T.ENGINE["B4"] = lambda: GateOnly(send=False)
T.SCORE["B4"] = "p_cal"

S = pd.read_csv("t9_sessions.csv")
S = S[S["split"] == "test"] if "split" in S else S
F = pd.read_csv("t9_flows.csv.gz", usecols=["session", "window", "Time", "p_cal"])
W = pd.read_csv("t9_windows.csv")
old = pd.read_csv("t9_runs.csv")
rows = []
for _, s in S.iterrows():
    g = F[F["session"] == s["session"]]
    if not len(g) or s["session"] not in set(old["session"]):
        continue
    t = W[W["session"] == s["session"]].sort_values("window")["t"].values
    by_w = {w: x for w, x in g.groupby("window")}
    t0 = float(g["Time"].min())
    for v in ("full", "B4"):
        first, _ = T.replay(v, by_w, len(t))
        rows.append({"session": s["session"], "class": s["class"], "type": s["type"], "variant": v,
                     "blocked": int(first is not None),
                     "seconds": round(float((t[first] if first is not None else t[-1]) - t0), 3)})
R = pd.DataFrame(rows)
out = ["PART 34 - GATE ONLY, NO TRUST MEMORY (exploratory, rules in gate_only_prereg.md)"]
# check: the replay of the proposed engine must match the saved Task 9 result
chk = R[R.variant == "full"].merge(old[old.variant == "full"], on="session", suffixes=("", "_old"))
out.append(f"check: proposed engine same as t9_runs.csv in {int(((chk.blocked == chk.blocked_old) & (np.abs(chk.seconds - chk.seconds_old) < 0.002)).sum())} of {len(chk)} sessions")
b = R[R["class"] == "benign"].pivot(index="session", columns="variant", values="blocked")
a = R[R["class"] == "attack"].pivot(index="session", columns="variant", values="seconds")
h = R[R["class"] == "attack"].pivot(index="session", columns="variant", values="blocked")
for v in ("full", "B4"):
    k = int(b[v].sum()); ci = binomtest(k, len(b)).proportion_ci(method="wilson")
    out.append(f"{v:4s} normal sessions blocked {k}/{len(b)} [{ci.low:.3f}, {ci.high:.3f}] | attacks blocked {int(h[v].sum())}/{len(a)}"
               f" | time to block median {a[v].median():.2f} s, p95 {np.percentile(a[v], 95):.2f} s")
x = int(((b.B4 == 1) & (b.full == 0)).sum()); y = int(((b.B4 == 0) & (b.full == 1)).sum())
out.append(f"normal sessions: only B4 blocked {x}, only proposed blocked {y}, exact sign test p = {binomtest(x, x + y).pvalue if x + y else 1.0:.3g}")
out.append(f"attack sessions: B4 earlier in {int((a.B4 < a.full).sum())}, same in {int((a.B4 == a.full).sum())}, later in {int((a.B4 > a.full).sum())}")
ft = b[(b.B4 == 1) | (b.full == 1)].index
out.append("types of normal sessions blocked by B4: " + str(R[(R.variant == "B4") & R.session.isin(ft) & (R.blocked == 1)]["type"].value_counts().to_dict()))
print("\n".join(out))
open("results_part34_gate_only.txt", "w").write("\n".join(out) + "\n")
