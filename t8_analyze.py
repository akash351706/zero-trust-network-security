"""Task 8 tables from t8_attacks.csv, t8_windows.csv, t8_benign.csv. Rules: task8_prereg.md.
    python t8_analyze.py [folder]     writes results_part27_task8.txt and t8_e4/e5/window/e6 tables"""
import os, sys
import numpy as np, pandas as pd

d = sys.argv[1] if len(sys.argv) > 1 else "."
A = pd.read_csv(os.path.join(d, "t8_attacks.csv")).drop_duplicates("id", keep="last")
W = pd.read_csv(os.path.join(d, "t8_windows.csv")).drop_duplicates(["id", "win"], keep="last")
B = pd.read_csv(os.path.join(d, "t8_benign.csv")).drop_duplicates(["id", "window_s"], keep="last")
M, out = 1.1, []


def say(*a):
    out.append(" ".join(str(x) for x in a))
    print(out[-1])


def wilson(k, n, z=1.96):
    if not n:
        return (np.nan, np.nan)
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)


def save(name, rows):
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(d, name), index=False)
    say(t.to_string(index=False))


W = W.sort_values(["id", "win"]).copy()
prev = W.groupby("id")["done"].shift()
W["proc"] = W["done"] - np.fmax(W["end"] + M, prev.fillna(-np.inf))
say("TASK 8 (rules in task8_prereg.md)")
say(f"attack runs {len(A)} | windows {len(W)} | normal-session rows {len(B)}")

# ---------- E4 ----------
say("\nE4: predicted against measured time to decision, s (fit on odd runs, test on even runs)")
E = A[A.part == "A"]
fit = W[W.id.isin(E[E.run % 2 == 1].id)]
b, a = np.polyfit(fit.flows, fit.proc, 1)
say(f"processing time = {a:.3f} + {1000 * b:.3f} ms per flow (fitted on {len(fit)} windows)")
rows = []
for _, r in E[E.run % 2 == 0].iterrows():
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
save("t8_e4_table.csv", [{"attack": k[0], "window_s": k[1], "runs": len(g), "median_measured": round(g.measured.median(), 2),
                          "median_predicted": round(g.predicted.median(), 2), "median_abs_err": round(g.err.median(), 2),
                          "max_abs_err": round(g.err.max(), 2)} for k, g in P.groupby(["attack", "window_s"])])
n_test = int((E.run % 2 == 0).sum())
say(f"test runs with a decision {len(P)} of {n_test} | median absolute error {P.err.median():.3f} s | "
    f"pass mark 0.5 s -> {'PASS' if P.err.median() <= 0.5 else 'FAIL'}")

# ---------- E5 (SDN) ----------
say("\nE5 (SDN): attack start to BLOCK rule, s. Target: 95% of blocks within 2 s (runs without a block count as late)")
rows = []
groups = [(k, g) for k, g in E.groupby(["attack", "window_s"])] + [(("ALL", w), g) for w, g in E.groupby("window_s")]
for (atk, w), g in groups:
    k = int((g.block_s <= 2.0).sum())
    lo, hi = wilson(k, len(g))
    x = g.block_s.dropna()
    rows.append({"attack": atk, "window_s": w, "runs": len(g), "blocked": len(x),
                 "median": round(x.median(), 2), "p95": round(np.percentile(x, 95), 2) if len(x) else np.nan,
                 "max": round(x.max(), 2), "within_2s": round(k / len(g), 3), "ci_low": lo, "ci_high": hi,
                 "target": "MET" if k / len(g) >= 0.95 else "MISSED"})
save("t8_e5_table.csv", rows)

# ---------- window length ----------
say("\nSHORTER WINDOW: normal sessions with any rate limit or block (same captures cut both ways)")
S = B[B.part == "B"] if "part" in B.columns else B[B.id.str.startswith("B-")]
rows = []
for (t, w), g in list(S.groupby(["type", "window_s"])) + [(("ALL", w), g) for w, g in S.groupby("window_s")]:
    rows.append({"type": t, "window_s": w, "sessions": len(g), "limited": int(g.limited.sum()), "blocked": int(g.blocked.sum()),
                 "flows": int(g.flows.sum()), "share_p05": round(g.flows_p05.sum() / max(g.flows.sum(), 1), 4),
                 "min_trust": round(g.min_Te.min(), 2)})
save("t8_window_table.csv", rows)
for col in ("limited", "blocked"):
    pv = S.pivot(index="id", columns="window_s", values=col).dropna().astype(bool)
    say(f"{col}: only with 1 s windows {int((pv[1] & ~pv[2]).sum())}, only with 2 s windows {int((pv[2] & ~pv[1]).sum())}, "
        f"both {int((pv[1] & pv[2]).sum())} (of {len(pv)} sessions)")

# ---------- E6 ----------
say("\nE6: delay, jitter, loss one at a time (2 s windows)")
C = A[A.part == "C"]
N = B[(B.window_s == 2) & B.type.isin(["web", "flash"]) & ((B.cond != "clean") | (B.run <= 5))]
order = ["clean", "delay50", "delay100", "delay200", "jitter20", "jitter40", "loss1", "loss5", "loss10"]
base = {atk: C[(C.cond == "clean") & (C.attack == atk)].block_s.median() for atk in C.attack.unique()}
base_n = int((N[N.cond == "clean"].limited | N[N.cond == "clean"].blocked).sum())
rows = []
for cond in order:
    g, n = C[C.cond == cond], N[N.cond == cond]
    if not len(g) and not len(n):
        continue
    row, harm = {"level": cond}, []
    for atk, short in (("syn_flood", "syn"), ("slowloris", "slow")):
        x = g[g.attack == atk]
        med = x.block_s.median()
        row[f"{short}_blocked"] = f"{x.block_s.notna().sum()}/{len(x)}"
        row[f"{short}_median_s"] = round(med, 2)
        row[f"{short}_max_s"] = round(x.block_s.max(), 2)
        if x.block_s.isna().any():
            harm.append(short + " not blocked")
        if med - base.get(atk, np.nan) > 1.0:
            harm.append(short + " slower")
    k = int((n.limited | n.blocked).sum())
    row["normal_limited_or_blocked"] = f"{k}/{len(n)}"
    row["normal_blocked"] = int(n.blocked.sum())
    if k > base_n:
        harm.append("more normal users hit")
    row["harmful"] = "-" if cond == "clean" else (", ".join(harm) if harm else "no")
    rows.append(row)
save("t8_e6_table.csv", rows)

# ---------- stalls ----------
s = W[W.proc > 1.0]
say(f"\nSTALLS: windows with processing above 1 s: {len(s)} of {len(W)} ({100 * len(s) / max(len(W), 1):.1f}%)")
if len(s):
    say(f"  their median flows {s.flows.median():.0f} (all windows {W.flows.median():.0f}), "
        f"median load {s.load1.median():.2f} (all {W.load1.median():.2f}), longest {s.proc.max():.2f} s")
say(f"runs that hit the 45 s limit without a block: {int(A.block_s.isna().sum())} of {len(A)}")
with open(os.path.join(d, "results_part27_task8.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
