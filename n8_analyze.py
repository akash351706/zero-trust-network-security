"""Task 7b analysis. Reads n8_window.csv and n8_flows.csv and prints the tables in results_part22_diag.txt.
    python n8_analyze.py"""
import numpy as np, pandas as pd
from scipy.stats import fisher_exact

rng = np.random.default_rng(0)
w, f = pd.read_csv("n8_window.csv"), pd.read_csv("n8_flows.csv")

print("PART A: share of SYNs found in the 2 s capture, by send time after the capture was started")
names = ["0.00-0.25", "0.25-0.50", "0.50-0.75", "0.75-1.00", "1.00-1.25", "1.25-1.50", "1.50-1.75", "1.75-2.00", "after 2.00"]
w["bin"] = pd.cut(w.offset, [-1, .25, .5, .75, 1, 1.25, 1.5, 1.75, 2, 99], labels=names)
t = w.groupby(["bin", "mode"], observed=True).captured.agg(["sum", "count", "mean"]).round(3)
print(t.to_string())
print()
for lo, hi, name in [(1.25, 1.75, "criterion, 1.25 to 1.75 s"), (0.0, 2.0, "whole 0 to 2 s")]:
    for m in ["current", "immediate"]:
        d = w[(w["mode"] == m) & (w.offset >= lo) & (w.offset <= hi)]
        g = d.groupby("trial").captured.agg(["sum", "count"]).values
        idx = rng.integers(0, len(g), (5000, len(g)))
        lohi = np.percentile(g[idx, 0].sum(1) / g[idx, 1].sum(1), [2.5, 97.5])
        k, n = int(g[:, 0].sum()), int(g[:, 1].sum())
        print(f"{name}, {m}: {k}/{n} = {100 * k / n:.1f}% (95% interval over trials {100 * lohi[0]:.1f} to {100 * lohi[1]:.1f})")
last = w[w.captured == 1].groupby(["mode", "trial"]).offset.max()
for m in ["current", "immediate"]:
    x = last.loc[m]
    print(f"latest captured send time per trial, {m}: median {x.median():.2f} s, range {x.min():.2f} to {x.max():.2f} s")

print()
print("PART B: single SYN flows with the harness packet counters off (0) and on (1)")
res = {}
for c, g in f.groupby("counters"):
    n, k = int(g.p.count()), int((g.p < 0.5).sum())
    res[c] = (k, n)
    print(f"counters {c}: sent {len(g)}, scored {n}, p<0.5 {k} ({100 * k / n:.1f}%), 0.5 to 0.9 {int(((g.p >= .5) & (g.p < .9)).sum())}, p>=0.9 {int((g.p >= .9).sum())}")
(k0, n0), (k1, n1) = res[0], res[1]
boot = rng.binomial(n1, k1 / n1, 20000) / n1 - rng.binomial(n0, k0 / n0, 20000) / n0
ci = 100 * np.percentile(boot, [2.5, 97.5])
print(f"difference (on minus off): {100 * (k1 / n1 - k0 / n0):.1f} points, 95% interval {ci[0]:.1f} to {ci[1]:.1f}, Fisher p = {fisher_exact([[k1, n1 - k1], [k0, n0 - k0]]).pvalue:.2f}")

print()
print("EXPLORATORY (not a planned test): score against flow duration (microseconds)")
d = f.dropna(subset=["p"])
for lo, hi, name in [(0, 300, "under 300"), (300, 600, "300 to 600"), (600, 1e12, "600 or more")]:
    g = d[(d["Flow Duration"] >= lo) & (d["Flow Duration"] < hi)]
    print(f"duration {name}: flows {len(g)}, p<0.5 {int((g.p < .5).sum())}")
low = d[d.p < .5]
print(f"flows with p<0.5: duration {low['Flow Duration'].min():.0f} to {low['Flow Duration'].max():.0f}; forward packets {sorted(int(x) for x in low['Total Fwd Packets'].unique())}, backward {sorted(int(x) for x in low['Total Backward Packets'].unique())}")
