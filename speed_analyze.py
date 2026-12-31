"""Speed stage A: apply the rules in speed_prereg.md. Written before the runs.
    python speed_analyze.py [folder]        writes results_part31_speed.txt and speed_table.csv"""
import os, sys
import numpy as np, pandas as pd
from scipy.stats import mannwhitneyu

folder = sys.argv[1] if len(sys.argv) > 1 else "."
path = lambda n: os.path.join(folder, n)
A, Wn = pd.read_csv(path("speed_attacks.csv")), pd.read_csv(path("speed_windows.csv"))
Bn, C = pd.read_csv(path("speed_benign.csv")), pd.read_csv(path("speed_capture_flows.csv"))
MARGIN, CFGS = {"current": 1.1, "fast": 0.25}, ("current", "fast")
out = []


def say(s=""):
    print(s)
    out.append(s)


def wilson(k, n, z=1.96):
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


A["t"] = A["block_s"].astype(float).fillna(np.inf)          # a run without a block counts as never
say("SPEED STAGE A (rules in speed_prereg.md)")
say(f"attack runs {len(A)} | windows {len(Wn)} | normal sessions {Bn['id'].nunique()} | capture check flows {C['p'].notna().sum()}")
say("\nTime from attack start to BLOCK, s (target unchanged: 95% within 2 s)")
rows = []
for atk in sorted(A["attack"].unique()) + ["ALL"]:
    for cfg in CFGS:
        g = A[(A["cfg"] == cfg) & ((A["attack"] == atk) | (atk == "ALL"))]
        k, n = int((g["t"] <= 2).sum()), len(g)
        lo, hi = wilson(k, n)
        rows.append({"attack": atk, "cfg": cfg, "runs": n, "blocked": int(np.isfinite(g["t"]).sum()),
                     "median": round(g["t"].median(), 2), "p95": round(g["t"].quantile(.95, interpolation="higher"), 2),
                     "within_2s": round(k / n, 3), "ci_low": round(lo, 3), "ci_high": round(hi, 3)})
T = pd.DataFrame(rows)
T.to_csv(path("speed_table.csv"), index=False)
say(T.to_string(index=False))

rng = np.random.default_rng(9)
groups = {(c, a): g["t"].values for (c, a), g in A.groupby(["cfg", "attack"])}


def med(cfg):
    return np.median(np.concatenate([rng.choice(v, len(v)) for (c, _), v in sorted(groups.items()) if c == cfg]))


diff = A[A.cfg == "current"]["t"].median() - A[A.cfg == "fast"]["t"].median()
boot = np.array([med("current") - med("fast") for _ in range(10000)])
lo, hi = np.percentile(boot, [2.5, 97.5])
p = mannwhitneyu(A[A.cfg == "current"]["t"], A[A.cfg == "fast"]["t"]).pvalue
h1 = bool(diff >= 1.0 and lo > 0)
say(f"\nH1: median difference (current - fast) {diff:.2f} s, 95% interval {lo:.2f} to {hi:.2f}, Mann-Whitney p = {p:.2g}"
    f" -> {'PASS' if h1 else 'FAIL'}")
fast = T[(T.attack == "ALL") & (T.cfg == "fast")].iloc[0]
say(f"E5: fast settings within 2 s {fast.within_2s:.3f} -> {'MET' if fast.within_2s >= 0.95 else 'MISSED'}")

blocked = {c: int(np.isfinite(A[A.cfg == c]["t"]).sum()) for c in CFGS}
g1 = blocked["fast"] >= blocked["current"]
say(f"G1: attacks blocked current {blocked['current']}, fast {blocked['fast']} -> {'PASS' if g1 else 'FAIL'}")
acted = {c: int(Bn[Bn.cfg == c][["limited", "blocked"]].any(axis=1).sum()) for c in CFGS}
g2 = acted["fast"] <= acted["current"]
say(f"G2: normal sessions limited or blocked current {acted['current']}, fast {acted['fast']} "
    f"(of {Bn['id'].nunique()}) -> {'PASS' if g2 else 'FAIL'}")
low = {m: float((g["p"].dropna() < 0.5).mean()) for m, g in C.groupby("mode")}
g3 = 100 * (low["new"] - low["old"]) <= 10
say(f"G3: single SYN flows with p < 0.5: old capture {100 * low['old']:.1f}%, new {100 * low['new']:.1f}% "
    f"(flows seen {int(C[C['mode'] == 'old'].p.notna().sum())} and {int(C[C['mode'] == 'new'].p.notna().sum())}) "
    f"-> {'PASS' if g3 else 'FAIL'}")
Wn["proc"] = Wn["done"] - Wn["end"] - Wn["cfg"].map(MARGIN)
q = Wn.groupby("cfg")["proc"].quantile(.95)
g4 = bool(q["fast"] <= 0.5)
say(f"G4: processing time, 95th percentile: current {q['current']:.2f} s, fast {q['fast']:.2f} s -> {'PASS' if g4 else 'FAIL'}")
say(f"    longest window: current {Wn[Wn.cfg == 'current'].proc.max():.2f} s, fast {Wn[Wn.cfg == 'fast'].proc.max():.2f} s")
say(f"\nVERDICT: fast settings {'ADOPTED' if h1 and g1 and g2 and g3 and g4 else 'NOT ADOPTED'}")
open(path("results_part31_speed.txt"), "w", encoding="utf-8").write("\n".join(out) + "\n")
