"""Task 7d analysis. Reads n10_flows.csv and prints the tables in results_part24_timing.txt.
    python n10_analyze.py"""
import numpy as np, pandas as pd
from scipy.stats import fisher_exact

d = pd.read_csv("n10_flows.csv").dropna(subset=["p"])
for m, g in d.groupby("immediate"):
    x = g["Flow Duration"]
    print(f"{'immediate' if m else 'normal'}: flows {len(g)}, p<0.5 {int((g.p < .5).sum())}, 0.5 to 0.9 "
          f"{int(((g.p >= .5) & (g.p < .9)).sum())}, p>=0.9 {int((g.p >= .9).sum())}, duration 600+ us "
          f"{int((x >= 600).sum())}, median duration {x.median():.0f} us (quartiles {x.quantile(.25):.0f} to {x.quantile(.75):.0f})")
a, b = d[d.immediate == 1], d[d.immediate == 0]
for name, ka, kb in [("D, share p<0.5", int((a.p < .5).sum()), int((b.p < .5).sum())),
                     ("E, share with duration 600+ us", int((a["Flow Duration"] >= 600).sum()),
                      int((b["Flow Duration"] >= 600).sum()))]:
    n1, n0 = len(a), len(b)
    rng = np.random.default_rng(0)
    ci = 100 * np.percentile(rng.binomial(n1, ka / n1, 20000) / n1 - rng.binomial(n0, kb / n0, 20000) / n0, [2.5, 97.5])
    print(f"{name}: immediate minus normal {100 * (ka / n1 - kb / n0):.1f} points, 95% interval {ci[0]:.1f} to "
          f"{ci[1]:.1f}, Fisher p = {fisher_exact([[ka, n1 - ka], [kb, n0 - kb]]).pvalue:.1g}")
print("score against duration (both modes together):")
for lo, hi in [(0, 100), (100, 300), (300, 600), (600, 1000), (1000, 1e12)]:
    g = d[(d["Flow Duration"] >= lo) & (d["Flow Duration"] < hi)]
    name = f"{lo} to {hi:.0f} us" if hi < 1e11 else f"{lo} us or more"
    print(f"  {name}: flows {len(g)}, p<0.5 {int((g.p < .5).sum())}")
