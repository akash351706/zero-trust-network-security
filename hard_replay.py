"""Task 3 analysis (offline, VM or Windows venv). Replays hard_flows.csv (difficult NORMAL traffic) through four decision variants:
  full (trust engine with gate) | nogate | B2 (static per-flow threshold p>=0.5, no memory) | B3 (Phase 1 formula, per-flow T<0.5)
Scores come from live_model.joblib (calibrated, trained only on the first 70% of live_flows.csv, so hard_flows.csv is unseen).
B3 on live flows: T = 1 - [0.55*p + 0.40*sigmoid(s) + 0.05*0], s = Isolation Forest score fitted on benign flows of the first 70% of live_flows.csv.
Rules are in task3_prereg.md (written before any run). Windows of 2 s, MIN_P 0.5, as in the live scorer.
Writes task3_runs.csv and results_part16_task3.txt.   Run:  python hard_replay.py"""
import types
import numpy as np, pandas as pd, joblib
from scipy.stats import binomtest
from sklearn.ensemble import IsolationForest
import ablation_engines as A
from zt_engine import TrustEngine

WINDOW, MIN_P, MAX_FEED = 2.0, 0.5, 50
CLOCK = [0.0]
A.time = types.SimpleNamespace(monotonic=lambda: CLOCK[0])
log = []
def say(s=""):
    print(s); log.append(str(s))

b = joblib.load("live_model.joblib"); feats, rf, cal = b["features"], b["model"], b.get("calibrator")
def clean(d): return d[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
live = pd.read_csv("live_flows.csv"); live = live[live.groupby("Run")["Run"].transform("size") >= 10].reset_index(drop=True)
tr = np.ones(len(live), dtype=bool)
for run, g in live.groupby("Run"):
    g = g.sort_values("Time"); tr[g.index[int(0.7 * len(g)):]] = False
iso = IsolationForest(n_estimators=100, random_state=0, n_jobs=2).fit(clean(live[tr & (live["Label"] == "Benign")]))
hard = pd.read_csv("hard_flows.csv")
X = clean(hard); p = rf.predict_proba(X)[:, 1]
hard["p"] = cal.predict(p) if cal is not None else p
sig = 1.0 / (1.0 + np.exp(-(-iso.score_samples(X))))
hard["p_b3"] = 0.55 * hard["p"] + 0.40 * sig            # = 1 - T_B3 with D = 0
hard["type"] = hard["Run"].str.split("-").str[1]

say("TASK 3 - difficult normal traffic (all flows are labelled Benign)")
say("\nSTEP 0 (gate): do some normal flows score high?  share of flows with p >= 0.5 / p >= 0.9, and max p, per type")
for t, g in hard.groupby("type"):
    say(f"  {t:7s} flows {len(g):6d} | share p>=0.5: {(g.p>=0.5).mean():.4f} | share p>=0.9: {(g.p>=0.9).mean():.4f} | max p {g.p.max():.3f} | B3 flows flagged (1-T>=0.5): {(g.p_b3>=0.5).mean():.4f}")
testable = {t: bool((g.p >= 0.5).any()) for t, g in hard.groupby("type")}
step0 = any(testable.values())
for t, ok in testable.items():
    say(f"STEP 0 {t:7s}: " + ("some normal flows score high - comparison is meaningful" if ok else "NOT TESTABLE - no normal flow scored p>=0.5, so the engine has nothing to help with"))

def run_variant(name, g):
    ip = g["SrcIP"].iloc[0]; g = g.sort_values("Time")
    eng = {"full": lambda: TrustEngine(send=False), "nogate": lambda: A.NoGateEngine(send=False),
           "B2": lambda: A.ThresholdEngine(send=False, conf=0.5), "B3": lambda: A.ThresholdEngine(send=False, conf=0.5)}[name]()
    col = "p_b3" if name == "B3" else "p"
    win = ((g["Time"] - g["Time"].iloc[0]) // WINDOW).astype(int).values
    pv = g[col].values; states = []
    for w in range(int(win.max()) + 1):
        CLOCK[0] = w * WINDOW
        ps = pv[win == w]; strong = ps[ps >= MIN_P]
        if len(strong) > MAX_FEED: strong = strong[np.linspace(0, len(strong) - 1, MAX_FEED).astype(int)]
        for q in (list(strong) if len(strong) else [0.0]): _, st, _ = eng.update(ip, float(q))
        states.append(st)
    return states.count("blocked") > 0, (states.count("limited") + states.count("blocked")) > 0

rows = []
for run, g in hard.groupby("Run"):
    r = {"run": run, "type": g["type"].iloc[0], "flows": len(g), "max_p": round(g.p.max(), 3)}
    for v in ("full", "nogate", "B2", "B3"):
        blk, act = run_variant(v, g); r[v + "_block"], r[v + "_action"] = int(blk), int(act)
    rows.append(r)
R = pd.DataFrame(rows); R.to_csv("task3_runs.csv", index=False)
say("\nRUNS WITH A FALSE BLOCK / WITH ANY ACTION (rate limit or block), per type and variant")
say(f"{'type':8s}{'runs':>5s} | " + " | ".join(f"{v:>13s}" for v in ("full", "nogate", "B2", "B3")))
for t, g in R.groupby("type"):
    say(f"{t:8s}{len(g):5d} | " + " | ".join(f"{int(g[v+'_block'].sum()):4d} / {int(g[v+'_action'].sum()):<4d}  " for v in ("full", "nogate", "B2", "B3")) + "   (block / any action)")
def wilson(k, n, z=1.96):
    if n == 0: return (np.nan, np.nan)
    ph = k / n; d = 1 + z * z / n; c = (ph + z * z / (2 * n)) / d; h = z * np.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)
say("\nFalse-block rate over runs with 95% Wilson interval")
for v in ("full", "nogate", "B2", "B3"):
    k, n = int(R[v + "_block"].sum()), len(R); lo, hi = wilson(k, n)
    say(f"  {v:7s} {k}/{n} = {k/n:.3f}  [{lo:.3f}, {hi:.3f}]")
say("\nFalse-block rate per type with 95% Wilson interval")
for t, g in R.groupby("type"):
    say(f"  {t:7s} " + " | ".join(f"{v} {int(g[v+'_block'].sum())}/{len(g)} [{wilson(int(g[v+'_block'].sum()), len(g))[0]:.2f}, {wilson(int(g[v+'_block'].sum()), len(g))[1]:.2f}]" for v in ("full", "nogate", "B2", "B3")))
pvals = []
for t, g in R.groupby("type"):
    for base in ("B2", "B3"):
        only_base = int(((g[base + "_block"] == 1) & (g["full_block"] == 0)).sum()); only_full = int(((g["full_block"] == 1) & (g[base + "_block"] == 0)).sum())
        n = only_base + only_full
        pv = binomtest(only_full, n, 0.5).pvalue if n else 1.0
        pvals.append((t, base, only_base, only_full, pv))
adj = {}
for base in ("B2", "B3"):
    fam = sorted((i for i, x in enumerate(pvals) if x[1] == base), key=lambda i: pvals[i][4]); m = len(fam); prev = 0.0
    for rank, i in enumerate(fam):
        prev = max(prev, min(1.0, (m - rank) * pvals[i][4])); adj[i] = prev
say("\nPaired exact (sign) test of false blocks, full vs baseline, Holm-corrected across the traffic types (one family per baseline)")
for i, (t, base, ob, of, pv) in enumerate(pvals):
    say(f"  {t:7s} full vs {base}: baseline-only blocks {ob}, full-only blocks {of}, p {pv:.4f}, Holm-adjusted {adj[i]:.4f}")
tot_full, tot_base = int(R["full_block"].sum()), int(R[["B2_block", "B3_block"]].sum().sum())
enough = bool(R.groupby("type").size().min() >= 10)
if not step0: verdict = "NOT TESTABLE (no normal flow scored high)"
elif tot_full == 0 and tot_base >= 1: verdict = "PASS (full: 0 false blocks; a baseline had at least one)"
elif tot_full == 0 and tot_base == 0: verdict = "NO-BENEFIT SHOWN (baselines were already clean)"
elif tot_full > int(R["B2_block"].sum()): verdict = "FAIL (full has more false blocks than B2)"
else: verdict = "MIXED (full has false blocks but not more than B2) - report as is"
say(f"\nPRE-SET VERDICT: {verdict}" + ("" if enough else "   [WARNING: fewer than 10 runs in some type; not a valid test yet]"))
say("Limits: single VM, simple traffic tools, one network campaign; flows in a run are not independent; model trained on the same hosts/tools; B3 adapted to the live model (IF fitted on live benign flows); replay, not live blocking; 2 s windows are cut by flow start time, so pauses between captures count as quiet windows.")
open("results_part16_task3.txt", "w").write("\n".join(log))
