"""Results of the Suricata comparison (rules: suri_prereg.md)."""
import json, sys
from math import sqrt
import pandas as pd

def wilson(k, n, z=1.959964):
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k}/{n} [{max(0, c - h):.3f}, {min(1, c + h):.3f}]"

ANY = "any" in sys.argv[1:]
PRE = "suri_any_" if ANY else "suri_"
RESULT = "results_part36_suricata_any.txt" if ANY else "results_part35_suricata.txt"
a, b = pd.read_csv(PRE + "attacks.csv"), pd.read_csv(PRE + "benign.csv")
out = ["SURICATA COMPARISON (rules: suri_prereg_any.md, EXTERNAL_NET any)" if ANY else "SURICATA COMPARISON (rules: suri_prereg.md)"]
for f in (PRE + "info.json", "suri_thresholds.json"):
    out.append(f"{f}: {json.dumps(json.load(open(f)))}")
out += ["", "ATTACK RUNS DETECTED"]
for name, col in (("ours, block", "block_s"), ("ours, first flag", "flag_s"), ("Suricata ET", "et_seen_s"),
                  ("Suricata ET+rate", "both")):
    if col == "both":
        a["both"] = a[["et_seen_s", "rate_seen_s"]].min(axis=1)
        a["both_pkt"] = a[["et_pkt_s", "rate_pkt_s"]].min(axis=1)
    out.append(f"  {name:18s} {wilson(int(a[col].notna().sum()), len(a))}")
    for atk, g in a.groupby("attack"):
        med = g[col].median()
        out.append(f"      {atk:10s} {int(g[col].notna().sum())}/{len(g)}   median {med:.2f} s" if pd.notna(med)
                   else f"      {atk:10s} 0/{len(g)}")
    if a[col].notna().any():
        out.append(f"      all detected runs: median {a[col].median():.2f} s")
out += ["", "NORMAL SESSIONS ACTED ON / ALERTED"]
ours = b.limited | b.blocked
both = (b.et_sev12 > 0) | (b.rate > 0)
for name, s in (("ours, limit or block", ours), ("Suricata ET", b.et_sev12 > 0), ("Suricata ET+rate", both),
                ("Suricata any alert", b.alerts_any > 0)):
    out.append(f"  {name:22s} {wilson(int(s.sum()), len(b))}   by type: {s.groupby(b.type).sum().to_dict()}")
out += ["", "CPU (percent of one core) and memory (MB), median over attack runs; normal sessions in brackets"]
for k in ("ours", "suri", "ctrl"):
    out.append(f"  {k:5s} cpu {a[f'cpu_{k}_pct'].median():.1f} ({b[f'wall_cpu_{k}_pct'].median():.1f})   "
               f"memory {a[f'rss_{k}_mb'].median():.0f} ({b[f'wall_rss_{k}_mb'].median():.0f})")
out += ["", f"H1 (ours acts on no more normal sessions than ET+rate alerts on): {'PASS' if ours.sum() <= both.sum() else 'FAIL'}",
        f"H2 (ours blocks at least as many attack runs as ET alerts on): "
        f"{'PASS' if a.block_s.notna().sum() >= a.et_seen_s.notna().sum() else 'FAIL'}"]
text = "\n".join(out) + "\n"
print(text)
open(RESULT, "w").write(text)
