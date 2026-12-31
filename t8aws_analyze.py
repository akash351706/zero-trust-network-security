"""Task 8, AWS part of E5. Rules: task8_prereg.md, task8_aws_prereg.md.
    python t8aws_analyze.py [folder]     writes results_part29_task8aws.txt"""
import os, sys
import numpy as np, pandas as pd

d = sys.argv[1] if len(sys.argv) > 1 else "."
out = []


def say(*a):
    out.append(" ".join(str(x) for x in a))
    print(out[-1])


def wilson(k, n, z=1.96):
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)


def line(name, x):
    return f"  {name:34s} median {x.median():.3f}  p95 {np.percentile(x, 95):.3f}  min {x.min():.3f}  max {x.max():.3f}"


L = pd.read_csv(os.path.join(d, "t8aws_live.csv")).drop_duplicates("id", keep="last")
C = pd.read_csv(os.path.join(d, "t8aws_cold.csv")).drop_duplicates(["pair", "kind"], keep="last")
say("TASK 8, AWS PART OF E5 (31 Dec 2026)")
say(f"\nLIVE: {len(L)} SYN floods from h1 (inside Mininet), 2 s windows; AWS answers: "
    f"{L.aws_s.notna().sum()} | statuses {L.aws_status.value_counts().to_dict()} | first-try answers {int((L.aws_attempt == 1).sum())}")
say("seconds from attack start:")
say(line("SDN block rule", L.block_s.dropna()))
say(line("AWS block answered (warm)", L.aws_s.dropna()))
say(line("AWS answer minus SDN rule", (L.aws_s - L.block_s).dropna()))
say(line("Lambda call time in these runs", L.aws_call_s.dropna()))
k = int((L.aws_s <= 2.0).sum())
lo, hi = wilson(k, len(L))
say(f"  within 2 s: {k} of {len(L)} (95% interval {lo} to {hi}) | target 95% -> {'MET' if k / len(L) >= 0.95 else 'MISSED'}")
say(f"  load before the run: max {L.load_start.max():.2f}")

say("\nDIRECT CALLS: 20 cold and 20 warm (seconds, measured at the caller)")
for kind, g in C.groupby("kind"):
    say(line(kind, g.call_s) + f" | with Init Duration {int(g.init_ms.notna().sum())} of {len(g)} | statuses {g.status.value_counts().to_dict()}")
extra = C[C.kind == "cold"].call_s.median() - C[C.kind == "warm"].call_s.median()
say(f"  median cold - median warm = {extra:.3f} s")
x = L.aws_s.dropna() + extra
say(f"\nCOMPUTED, NOT MEASURED - cold end to end = warm live time + {extra:.3f} s: median {x.median():.2f} s, "
    f"max {x.max():.2f} s, within 2 s: {int((x <= 2).sum())} of {len(x)}")
with open(os.path.join(d, "results_part29_task8aws.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
