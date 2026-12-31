"""Unblock time: apply the rules in unblock_prereg.md. Written before the runs.
    python unblock_analyze.py [folder]        writes results_part33_unblock.txt"""
import os, sys
import pandas as pd

folder = sys.argv[1] if len(sys.argv) > 1 else "."
R = pd.read_csv(os.path.join(folder, "unblock_runs.csv"))
out = ["PART 33 - UNBLOCK TIME (rules in unblock_prereg.md)", f"runs {len(R)} (planned 10)", "", R.to_string(index=False), ""]


def line(name, col):
    v = R[col].dropna()
    out.append(f"{name}: measured in {len(v)} of {len(R)} runs" + (f", median {v.median():.1f} s, range {v.min():.1f} to "
               f"{v.max():.1f} s" if len(v) else ""))
    return v.median() if len(v) == len(R) else float("nan")      # a missing run fails the rule


line("flood start to BLOCK", "block_s")
mu = line("flood end to UNBLOCK (speed limited)", "unblock_s")
mn = line("flood end to fully normal", "normal_s")
good = R.block_s.notna() & R.unblock_s.notna() & (R.reach_after.astype(str) == "True")
r1 = len(R) == 10 and bool(good.all())
out += ["", f"R1: blocked, unblocked and reaching the server afterwards in {int(good.sum())} of {len(R)} runs -> {'PASS' if r1 else 'FAIL'}",
        f"R2: median to UNBLOCK {mu:.1f} s (rule 87 to 101) -> {'PASS' if 87 <= mu <= 101 else 'FAIL'}",
        f"R3: median to fully normal {mn:.1f} s (rule 115 to 129) -> {'PASS' if 115 <= mn <= 129 else 'FAIL'}",
        f"drop rule seen on the switch while blocked: {int((R.drop_rule_seen.astype(str) == 'True').sum())} of {len(R)} runs"]
print("\n".join(out))
open(os.path.join(folder, "results_part33_unblock.txt"), "w", encoding="utf-8").write("\n".join(out) + "\n")
