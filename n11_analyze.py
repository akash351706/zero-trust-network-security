"""Task 7e analysis, written before the runs. Judges n11 runs with the Task 7 code, then shows all three versions.
    python n11_analyze.py"""
import pandas as pd

src = open("n7_analyze.py", encoding="utf-8").read()
for a, b in [('"n7_runs.csv"', '"n11_runs.csv"'), ('"n7_steps.csv"', '"n11_steps.csv"'),
             ('"n7_table.csv"', '"n11_table.csv"'),
             ('"results_part21_n3_n2.txt"', '"results_part25_continuous.txt"'),
             ('"Task 7 results: live test of N2 and N3"', '"Task 7e results: never-stopping capture"'),
             ("L2_PRED = 5 * (2 + 0.03 + 0.1)", "L2_PRED = 5 * (2 + 1.1 + 0.03 + 0.1)")]:
    assert a in src, a
    src = src.replace(a, b)
exec(compile(src, "n7_analyze (n11 files)", "exec"), {"__name__": "__main__"})

out = ["", "ALL THREE CAPTURE VERSIONS (7 = stopped each window, 9 = immediate mode, 11 = never stops)"]
m = None
for v in (7, 9, 11):
    t = pd.read_csv(f"n{v}_table.csv")[["test", "policy", "blocked_runs", "median_leak", "passed"]]
    t = t.rename(columns={c: f"{c}_{v}" for c in ("blocked_runs", "median_leak", "passed")})
    m = t if m is None else m.merge(t, on=["test", "policy"])
out.append(m.to_string(index=False))
for v in (7, 9, 11):
    S, R = pd.read_csv(f"n{v}_steps.csv"), pd.read_csv(f"n{v}_runs.csv")
    got, sent = int(S[S.test == "L2"].flows.sum()), int(R[R.test == "L2"].sent.sum())
    one = S[S.flows == 1]
    low = (one.p_med < 0.5).mean()
    out.append(f"version {v}: rows passed {int(m[f'passed_{v}'].sum())} of {len(m)}; fast test {got} of {sent} flows "
               f"reached the scorer ({got / sent:.2f}); single-flow windows below 0.5: {100 * low:.0f}%")
    if v == 11:
        out.append(f"hypothesis F (at least 0.95): {'SUPPORTED' if got / sent >= 0.95 else 'NOT SUPPORTED'}")
        out.append(f"hypothesis G (at most 20%): {'SUPPORTED' if low <= 0.20 else 'NOT SUPPORTED'}")
print("\n".join(out))
open("results_part25_continuous.txt", "a", encoding="utf-8").write("\n".join(out) + "\n")
