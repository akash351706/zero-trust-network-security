"""Task 8b: E4/E5 of the repeat (t8b_*.csv) next to the first recording (t8_*.csv). Rules: task8b_prereg.md.
    python t8b_analyze.py [folder]     writes results_part28_task8b.txt and t8b_e4/e5 tables. Same formulas as t8_analyze.py."""
import os, sys
import numpy as np, pandas as pd

d = sys.argv[1] if len(sys.argv) > 1 else "."
M, out = 1.1, []


def say(*a):
    out.append(" ".join(str(x) for x in a))
    print(out[-1])


def wilson(k, n, z=1.96):
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)


def load(att, win):
    A = pd.read_csv(os.path.join(d, att)).drop_duplicates("id", keep="last")
    A = A[A.part == "A"].copy()
    W = pd.read_csv(os.path.join(d, win)).drop_duplicates(["id", "win"], keep="last")
    W = W[W.id.isin(A.id)].sort_values(["id", "win"]).copy()
    prev = W.groupby("id")["done"].shift()
    W["proc"] = W["done"] - np.fmax(W["end"] + M, prev.fillna(-np.inf))
    return A, W


def e4(A, W):
    fit = W[W.id.isin(A[A.run % 2 == 1].id)]
    b, a = np.polyfit(fit.flows, fit.proc, 1)
    rows = []
    for _, r in A[A.run % 2 == 0].iterrows():
        g = W[W.id == r.id]
        hit = g[(g.end > r.t_attack) & g.state.isin(["limited", "blocked"])]
        if not len(hit) or pd.isna(r.decision_s):
            continue
        done = -np.inf
        for _, w in g[g.win <= hit.win.iloc[0]].iterrows():
            done = max(w.end + M, done) + a + b * w.flows
        rows.append({"attack": r.attack, "window_s": r.window_s, "measured": r.decision_s, "predicted": done - r.t_attack})
    P = pd.DataFrame(rows)
    P["err"] = (P.measured - P.predicted).abs()
    return a, b, len(fit), P


def e5(A):
    rows = []
    groups = [(k, g) for k, g in A.groupby(["attack", "window_s"])] + [(("ALL", w), g) for w, g in A.groupby("window_s")]
    for (atk, w), g in groups:
        k = int((g.block_s <= 2.0).sum())
        lo, hi = wilson(k, len(g))
        x = g.block_s.dropna()
        rows.append({"attack": atk, "window_s": w, "runs": len(g), "blocked": len(x), "median": round(x.median(), 2),
                     "p95": round(np.percentile(x, 95), 2), "max": round(x.max(), 2), "within_2s": round(k / len(g), 3),
                     "ci_low": lo, "ci_high": hi, "target": "MET" if k / len(g) >= 0.95 else "MISSED"})
    return pd.DataFrame(rows)


A1, W1 = load("t8_attacks.csv", "t8_windows.csv")
A2, W2 = load("t8b_attacks.csv", "t8b_windows.csv")

say("TASK 8b: E4/E5 timing runs repeated on 31 Dec 2026 (rules in task8b_prereg.md). First recording kept.")
same = set(A1.id) == set(A2.id)
m = A1.merge(A2, on="id", suffixes=("_1", "_2"))
say(f"runs: first {len(A1)}, repeat {len(A2)}, same names {same}; windows: first {len(W1)}, repeat {len(W2)}")
say(f"attack start moment inside the window, largest difference between recordings: {(m.phase_1 - m.phase_2).abs().max():.3f} s")

say("\nMACHINE LOAD (1-minute average, first window of each run)")
for n, W, A in (("first", W1, A1), ("repeat", W2, A2)):
    l = W[W.win == 1].load1
    say(f"  {n:6s}: median {l.median():.2f}, max {l.max():.2f}, runs above 1.5: {int((l > 1.5).sum())} of {len(l)}")
say(f"  repeat, load before the run (recorded by the script): max {A2.load_start.max():.2f}, above 2.0: "
    f"{int((A2.load_start > 2.0).sum())}, runs that waited: {int((A2.waited_s >= 2).sum())}, longest wait {A2.waited_s.max():.1f} s")

say("\nE4: predicted against measured time to decision, s (fit on odd runs, test on even runs; pass: median error <= 0.5)")
tabs = []
for n, A, W in (("first", A1, W1), ("repeat", A2, W2)):
    a, b, nfit, P = e4(A, W)
    med = P.err.median()
    say(f"  {n:6s}: processing = {a:.3f} s + {1000 * b:.3f} ms per flow ({nfit} windows) | test runs {len(P)} | "
        f"median abs error {med:.3f} s, max {P.err.max():.2f} s -> {'PASS' if med <= 0.5 else 'FAIL'}")
    for k, g in P.groupby(["attack", "window_s"]):
        tabs.append({"recording": n, "attack": k[0], "window_s": k[1], "runs": len(g), "median_measured": round(g.measured.median(), 2),
                     "median_predicted": round(g.predicted.median(), 2), "median_abs_err": round(g.err.median(), 2),
                     "max_abs_err": round(g.err.max(), 2)})
T4 = pd.DataFrame(tabs)
T4.to_csv(os.path.join(d, "t8b_e4_table.csv"), index=False)
say(T4[T4.recording == "repeat"].drop(columns="recording").to_string(index=False))

say("\nE5 (SDN): attack start to BLOCK, s. Target (unchanged): 95% of blocks within 2 s")
E1, E2 = e5(A1), e5(A2)
T5 = pd.concat([E1.assign(recording="first"), E2.assign(recording="repeat")])
T5.to_csv(os.path.join(d, "t8b_e5_table.csv"), index=False)
say(E1[["attack", "window_s", "median", "p95", "max", "within_2s"]].merge(
    E2[["attack", "window_s", "blocked", "median", "p95", "max", "within_2s", "target"]],
    on=["attack", "window_s"], suffixes=("_first", "_repeat")).to_string(index=False))
for w, g in E2[E2.attack == "ALL"].groupby("window_s"):
    say(f"  repeat, {w} s windows: within 2 s {g.within_2s.iloc[0]:.3f}, 95% interval {g.ci_low.iloc[0]} to {g.ci_high.iloc[0]}")

say("\nSTALLS: windows with processing above 1 s")
for n, W in (("first", W1), ("repeat", W2)):
    s = W[W.proc > 1.0]
    say(f"  {n:6s}: {len(s)} of {len(W)} ({100 * len(s) / len(W):.1f}%), their median flows {s.flows.median():.0f}, "
        f"median load {s.load1.median():.2f}, longest {s.proc.max():.2f} s")
say(f"runs without a block: first {int(A1.block_s.isna().sum())}, repeat {int(A2.block_s.isna().sum())}")
with open(os.path.join(d, "results_part28_task8b.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
