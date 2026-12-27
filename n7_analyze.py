"""Task 7: judge the live runs against the rules in task7_prereg.md.
The judging rules were fixed before any run. This script was written after the full run started; when the last
change was made (the L2 flow count), only the first 7 of 210 run lines had been seen.
Run in the folder with n7_runs.csv, n7_steps.csv and the two prediction files:  python n7_analyze.py
Writes results_part21_n3_n2.txt and n7_table.csv."""
import numpy as np, pandas as pd

PASS_SHARE = 0.80
L2_TOL = 0.25
L2_PRED = 5 * (2 + 0.03 + 0.1)          # 5 flows/s x (window + median processing + controller poll)
FLOW_RATE_NOTE = "L2 predicted leak is the same for all policies"

R = pd.read_csv("n7_runs.csv")
S = pd.read_csv("n7_steps.csv")
P = pd.read_csv("n7_predictions.csv")
M = pd.read_csv("n7_predictions_measured.csv")
out = []


def say(s=""):
    print(s)
    out.append(str(s))


def judge(test, g, p):
    """Share of runs that agree with the p = 1.0 prediction."""
    if test == "L1":                                    # leak within 1 flow
        return float((abs(g.leak - p.pred_leak) <= 1).mean())
    if not p.pred_blocked:                              # predicted to stay unblocked
        return float((~g.blocked).mean())
    return float((g.blocked & (abs(g.block_step - p.pred_block_step) <= 1)).mean())


say("Task 7 results: live test of N2 and N3")
say(f"runs: {len(R)}  duplicates: {R.duplicated(['test', 'policy', 'run']).sum()}")
say(f"probe packets that reached h2 after a block: {int(R.probe_arrived.sum())} of {int(R.probe_sent.sum())} sent")
rows = []
for (test, pol), g in R.groupby(["test", "policy"], sort=False):
    row = dict(test=test, policy=pol, runs=len(g), blocked_runs=int(g.blocked.sum()),
               median_block_step=g.block_step.median(), min_step=g.block_step.min(), max_step=g.block_step.max(),
               median_leak=g.leak.median(), missed_windows=int(g.missed_windows.sum()))
    if test == "L2":
        row.update(pred_leak=round(L2_PRED, 1), agree_share=np.nan,
                   passed=bool(abs(g.leak.median() - L2_PRED) <= L2_TOL * L2_PRED))
    else:
        p = P[(P.test == test) & (P.policy == pol)].iloc[0]
        share = judge(test, g, p)
        row.update(pred_blocked=bool(p.pred_blocked), pred_block_step=p.pred_block_step, pred_leak=p.pred_leak,
                   agree_share=round(share, 2), passed=bool(share >= PASS_SHARE))
        q = M[(M.test == test) & (M.policy == pol)]
        if len(q):                                      # third prediction, added after the smoke run
            row.update(measured_frac_blocked=q.iloc[0].frac_blocked, measured_median_step=q.iloc[0].median_step)
    rows.append(row)
T = pd.DataFrame(rows)
T.to_csv("n7_table.csv", index=False)
say("\nAll tests (agree_share and passed use the p = 1.0 prediction; 'measured' columns are the later prediction)")
say(T.to_string(index=False))

say("\nL2 note: " + FLOW_RATE_NOTE)
n3 = T[(T.policy == "current") & (T.test != "L2")]
say(f"\nN3 (current engine): tests passed {int(n3.passed.sum())} of {len(n3)}; not passed: "
    f"{', '.join(n3[~n3.passed].test) or 'none'}")
say("Evasion limit, share of attack steps: formula 0.125, search 0.136 (p=1.0). Live pattern results:")
for test, share in (("best", 6 / 44), ("gap7", 1 / 8), ("gap6", 1 / 7), ("gap5", 1 / 6)):
    g = R[(R.test == test) & (R.policy == "current")]
    if len(g):
        say(f"  {test}: share {share:.3f}, never blocked in {int((~g.blocked).sum())} of {len(g)} runs")

say("\nN2 compared with P0 and B2: median leak (flows that reached h2)")
say(R.pivot_table(index="test", columns="policy", values="leak", aggfunc="median", sort=False).to_string())
say("N2 budgets: false blocks are not measured in these runs (attacker only). The offline replay gives N2 the same "
    "wrongly blocked sources as the current engine and MISSES the 0.1% budget (0.14%). f* <= 0.10 is judged from "
    "the offline value 0.0051; live, N2 is only tested on the gap 7 and frog patterns.")

say("\nExploratory: how many of the sent flows reached the scorer in the fast test (L2)")
f = S[S.test == "L2"].groupby(["policy", "run"]).flows.sum().rename("scored").reset_index()
f = f.merge(R[R.test == "L2"][["policy", "run", "sent"]], on=["policy", "run"])
say(f"  flows scored {int(f.scored.sum())} of {int(f.sent.sum())} sent ({f.scored.sum() / max(f.sent.sum(), 1):.2f})")
first = S[(S.test == "L2") & (S.step == 1)]
say("  strong flows in the first window, by policy (min / median / max):")
say(first.groupby("policy").strong.agg(["min", "median", "max"]).to_string())

say("\nScores of the attack flows seen in the runs (lowest and median per window)")
w = S[S.p_med.notna()]
for name, g in w.groupby("test", sort=False):
    say(f"  {name:6s} windows={len(g):5d}  share with median p >= 0.9: {(g.p_med >= 0.9).mean():.3f}"
        f"  share below 0.5: {(g.p_med < 0.5).mean():.3f}")

open("results_part21_n3_n2.txt", "w").write("\n".join(out) + "\n")
