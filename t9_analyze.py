"""Task 9 analysis. Rules: t9_prereg.md (committed before any recording).
    python t9_analyze.py [folder]
Reads t9_sessions.csv, t9_windows.csv, t9_flows.csv.gz, live_model.joblib, live_flows.csv.
Writes t9_runs.csv, t9_table.csv and results_part30_task9.txt."""
import os, sys, types
import joblib, numpy as np, pandas as pd
from scipy.stats import binomtest, rankdata, wilcoxon
from sklearn.ensemble import IsolationForest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ablation_engines as A
from zt_engine import TrustEngine

MIN_P, MAX_FEED, BOOT, SEED = 0.5, 50, 10000, 9
VARIANTS = ("full", "nogate", "B1", "B2", "B3")
BASE = ("B1", "B2", "B3")
SCORE = {"full": "p_cal", "nogate": "p_cal", "B1": "p_raw", "B2": "p_cal", "B3": "p_b3"}
ENGINE = {"full": lambda: TrustEngine(send=False), "nogate": lambda: A.NoGateEngine(send=False),
          "B1": lambda: A.ThresholdEngine(send=False, conf=0.5), "B2": lambda: A.ThresholdEngine(send=False, conf=0.5),
          "B3": lambda: A.ThresholdEngine(send=False, conf=0.5)}


def replay(variant, by_window, nwin):
    """Index of the first window in which the source is blocked, and whether anything was done at all."""
    eng, col, first, acted = ENGINE[variant](), SCORE[variant], None, False
    for w in range(nwin):
        ps = by_window[w][col].values if w in by_window else np.array([])
        strong = ps[ps >= MIN_P]
        if len(strong) > MAX_FEED:
            strong = strong[np.linspace(0, len(strong) - 1, MAX_FEED).astype(int)]
        for p in (list(strong) if len(strong) else [0.0]):
            _, st, _ = eng.update("h", float(p))
            acted |= st in ("limited", "blocked")
            if st == "blocked" and first is None:
                first = w
    return first, acted


def ci(values, stat, rng):
    v = np.asarray(values, float)
    if not len(v):
        return (np.nan, np.nan)
    d = [stat(v[rng.integers(0, len(v), len(v))]) for _ in range(BOOT)]
    return tuple(np.percentile(d, [2.5, 97.5]))


def holm(ps):
    order = np.argsort(ps)
    adj, prev = np.empty(len(ps)), 0.0
    for rank, i in enumerate(order):
        prev = max(prev, min(1.0, (len(ps) - rank) * ps[i]))
        adj[i] = prev
    return adj


def macro_f1(y, pred):
    out = []
    for c in (0, 1):
        tp = np.sum((pred == c) & (y == c)); fp = np.sum((pred == c) & (y != c)); fn = np.sum((pred != c) & (y == c))
        out.append(2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0)
    return float(np.mean(out))


def main(folder):
    path = lambda f: os.path.join(folder, f)
    S = pd.read_csv(path("t9_sessions.csv"))
    W = pd.read_csv(path("t9_windows.csv"))
    F = pd.read_csv(path("t9_flows.csv.gz"), low_memory=False)
    b = joblib.load(path("live_model.joblib"))
    feats = b["features"]
    clean = lambda d: d[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    live = pd.read_csv(path("live_flows.csv"))                 # B3's anomaly score, built exactly as in Task 3
    live = live[live.groupby("Run")["Run"].transform("size") >= 10].reset_index(drop=True)
    tr = np.ones(len(live), dtype=bool)
    for _, g in live.groupby("Run"):
        tr[g.sort_values("Time").index[int(0.7 * len(g)):]] = False
    iso = IsolationForest(n_estimators=100, random_state=0, n_jobs=2).fit(clean(live[tr & (live["Label"] == "Benign")]))
    F["p_b3"] = 0.55 * F["p_cal"] + 0.40 / (1.0 + np.exp(-(-iso.score_samples(clean(F)))))

    clock = [0.0]
    A.time = types.SimpleNamespace(monotonic=lambda: clock[0])  # only the first block is used, so no hold ends
    flows = {s: g.sort_values("Time") for s, g in F.groupby("session")}
    rows, empty = [], []
    for s in S.to_dict("records"):          # "class" is a Python keyword, so not itertuples
        g = flows.get(s["session"])
        if g is None:
            empty.append(s["session"])
            continue
        t = W[W.session == s["session"]].sort_values("window")["t"].values
        t0 = float(g["Time"].min())
        by_w = {w: x for w, x in g.groupby("window")}
        for v in VARIANTS:
            first, acted = replay(v, by_w, len(t))
            rows.append({"session": s["session"], "cond": s["cond"], "type": s["type"], "class": s["class"],
                         "variant": v, "flows": len(g), "blocked": int(first is not None), "acted": int(acted),
                         "block_window": first, "seconds": round(float((t[first] if first is not None else t[-1]) - t0), 3)})
    R = pd.DataFrame(rows)
    R.to_csv(path("t9_runs.csv"), index=False)

    out = []
    def say(x=""):
        print(x); out.append(x)
    rng = np.random.default_rng(SEED)
    say("TASK 9 - ablation on harder traffic (rules in t9_prereg.md)")
    say(f"sessions {len(S)} | with flows {R.session.nunique()} | without any flow (left out) {len(empty)} {empty}")
    say(f"saved flows {len(F)}")
    ben = R[R["class"] == "benign"].pivot(index="session", columns="variant", values="blocked")
    act = R[R["class"] == "benign"].pivot(index="session", columns="variant", values="acted")
    att = R[R["class"] == "attack"].pivot(index="session", columns="variant", values="seconds")
    hit = R[R["class"] == "attack"].pivot(index="session", columns="variant", values="blocked")
    y = (F["session"].map(S.set_index("session")["class"]) == "attack").astype(int).values
    sess = F["session"].values
    ids = pd.unique(sess)
    where = {s: np.flatnonzero(sess == s) for s in ids}
    table = []
    say(f"\nBY VARIANT  (normal sessions {len(ben)}, attack sessions {len(att)})")
    for v in VARIANTS:
        pred = (F[SCORE[v]] >= 0.5).astype(int).values
        cnt = np.array([[np.sum((pred[where[s]] == c) & (y[where[s]] == d)) for c in (0, 1) for d in (0, 1)] for s in ids])
        def f1c(c):
            tn, fn, fp, tp = c
            return 0.5 * (2 * tp / max(2 * tp + fp + fn, 1) + 2 * tn / max(2 * tn + fn + fp, 1))
        boot = [f1c(cnt[rng.integers(0, len(ids), len(ids))].sum(0)) for _ in range(2000)]
        k = int(ben[v].sum())
        w = binomtest(k, len(ben)).proportion_ci(method="wilson")
        med, p95 = float(att[v].median()), float(np.percentile(att[v], 95))
        row = {"variant": v, "false_blocks": k, "normal_sessions": len(ben), "false_block_rate": k / len(ben),
               "fb_lo": w.low, "fb_hi": w.high, "false_actions": int(act[v].sum()),
               "attack_sessions": len(att), "attack_blocked": int(hit[v].sum()), "ttb_median_s": med,
               "ttb_p95_s": p95, "macro_f1": macro_f1(y, pred),
               "f1_lo": float(np.percentile(boot, 2.5)), "f1_hi": float(np.percentile(boot, 97.5))}
        row["ttb_med_lo"], row["ttb_med_hi"] = ci(att[v], np.median, rng)
        row["ttb_p95_lo"], row["ttb_p95_hi"] = ci(att[v], lambda a: np.percentile(a, 95), rng)
        table.append(row)
        say(f"  {v:6s} false blocks {k}/{len(ben)} [{w.low:.3f}, {w.high:.3f}] | any action {row['false_actions']}"
            f" | attacks blocked {row['attack_blocked']}/{len(att)} | time to block median {med:.2f} s"
            f" [{row['ttb_med_lo']:.2f}, {row['ttb_med_hi']:.2f}], p95 {p95:.2f} s [{row['ttb_p95_lo']:.2f}, {row['ttb_p95_hi']:.2f}]"
            f" | Macro-F1 {row['macro_f1']:.4f} [{row['f1_lo']:.4f}, {row['f1_hi']:.4f}]")
    pd.DataFrame(table).to_csv(path("t9_table.csv"), index=False)

    tests = []
    for v in BASE:
        only_b = int(((ben[v] == 1) & (ben["full"] == 0)).sum()); only_f = int(((ben["full"] == 1) & (ben[v] == 0)).sum())
        p = binomtest(only_f, only_f + only_b, 0.5).pvalue if only_f + only_b else 1.0
        d = (ben["full"] - ben[v]).values
        lo, hi = ci(d, np.mean, rng)
        tests.append({"m": "false-block rate", "v": v, "p": p, "diff": float(d.mean()), "lo": lo, "hi": hi,
                      "extra": f"baseline-only {only_b}, full-only {only_f}"})
        d = (att["full"] - att[v]).values
        nz = d[d != 0]
        if len(nz):
            p = float(wilcoxon(nz).pvalue)
            r = rankdata(np.abs(nz))
            rb = float((r[nz > 0].sum() - r[nz < 0].sum()) / r.sum())
        else:
            p, rb = 1.0, 0.0
        lo, hi = ci(d, np.median, rng)
        tests.append({"m": "time to block (s)", "v": v, "p": p, "diff": float(np.median(d)), "lo": lo, "hi": hi,
                      "extra": f"rank-biserial {rb:+.2f}, pairs that differ {len(nz)}/{len(d)}"})
    for t, a in zip(tests, holm(np.array([t["p"] for t in tests]))):
        t["adj"] = float(a)
    say("\nPRIMARY TESTS, full minus baseline (six tests, Holm corrected)")
    for t in tests:
        say(f"  {t['m']:18s} vs {t['v']}: difference {t['diff']:+.3f} [{t['lo']:+.3f}, {t['hi']:+.3f}]"
            f"  p {t['p']:.4g}  Holm {t['adj']:.4g}  ({t['extra']})")

    say("\nPRE-SET VERDICTS")
    for t in tests:
        if t["m"] != "false-block rate":
            continue
        v = t["v"]
        if ben["full"].sum() == 0 and ben[v].sum() == 0:
            verdict = "NOT TESTABLE (neither blocked a normal session)"
        elif t["diff"] < 0 and t["adj"] < 0.05:
            verdict = "SHOWN"
        elif t["diff"] > 0 and t["adj"] < 0.05:
            verdict = "NOT SHOWN (full is worse)"
        else:
            verdict = "NOT SHOWN"
        say(f"  H1 against {v}: {verdict}")
    d = float(np.median(att["full"] - att["B2"])); share = float(hit["full"].mean())
    say(f"  H2: {'MET' if d <= 2.0 and share >= 0.9 else 'NOT MET'} (median paired difference {d:+.2f} s, full blocked {share:.0%} of attack sessions)")

    say("\nEVIDENCE GATE (full against nogate; not part of the test family)")
    say(f"  normal sessions blocked: full {int(ben.full.sum())}, nogate {int(ben.nogate.sum())} | any action: full {int(act.full.sum())}, nogate {int(act.nogate.sum())}")
    say(f"  attack sessions blocked: full {int(hit.full.sum())}, nogate {int(hit.nogate.sum())} | median paired time difference {float(np.median(att.full - att.nogate)):+.2f} s")

    say("\nBY NETWORK AND TRAFFIC TYPE: normal = sessions blocked; attack = blocked, median seconds")
    for (cond, typ), g in R.groupby(["cond", "type"]):
        n = g.session.nunique()
        cells = []
        for v in VARIANTS:
            h = g[g.variant == v]
            cells.append(f"{v} {int(h.blocked.sum())}/{n}" + (f" {h.seconds.median():.1f}s" if h["class"].iloc[0] == "attack" else ""))
        say(f"  {cond:8s} {typ:9s} " + " | ".join(cells))
    say("\nLimits: one VM, emulated traffic, one tester; model trained on the same hosts and tools; at most 200 flows"
        "\nsaved per window; replay, not live blocking; action delay not included.")
    with open(path("results_part30_task9.txt"), "w") as f:
        f.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
