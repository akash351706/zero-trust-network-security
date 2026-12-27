"""Task 7c analysis, written before the runs. Judges n9 runs with the Task 7 code, then compares before and after.
    python n9_analyze.py"""
import pandas as pd

src = open("n7_analyze.py", encoding="utf-8").read()
for a, b in [('"n7_runs.csv"', '"n9_runs.csv"'), ('"n7_steps.csv"', '"n9_steps.csv"'),
             ('"n7_table.csv"', '"n9_table.csv"'), ('"results_part21_n3_n2.txt"', '"results_part23_rerun.txt"'),
             ('"Task 7 results: live test of N2 and N3"', '"Task 7c results: the same runs after the capture fix"')]:
    assert a in src, a
    src = src.replace(a, b)
exec(compile(src, "n7_analyze (n9 files)", "exec"), {"__name__": "__main__"})

out = ["", "BEFORE AND AFTER THE CAPTURE FIX"]
old, new = pd.read_csv("n7_table.csv"), pd.read_csv("n9_table.csv")
cols = ["test", "policy", "runs", "blocked_runs", "median_block_step", "median_leak", "passed"]
m = old[cols].merge(new[cols], on=["test", "policy"], suffixes=("_before", "_after"))
out.append(m.to_string(index=False))
out.append(f"rows passed: before {int(old.passed.sum())} of {len(old)}, after {int(new.passed.sum())} of {len(new)}")
for name, s_file, r_file in [("before", "n7_steps.csv", "n7_runs.csv"), ("after", "n9_steps.csv", "n9_runs.csv")]:
    S, R = pd.read_csv(s_file), pd.read_csv(r_file)
    got, sent = S[S.test == "L2"].flows.sum(), R[R.test == "L2"].sent.sum()
    out.append(f"fast test, flows that reached the scorer, {name}: {int(got)} of {int(sent)} ({got / sent:.2f})")
    if name == "after":
        out.append(f"hypothesis C (at least 0.85): {'SUPPORTED' if got / sent >= 0.85 else 'NOT SUPPORTED'}")
print("\n".join(out))
open("results_part23_rerun.txt", "a", encoding="utf-8").write("\n".join(out) + "\n")
