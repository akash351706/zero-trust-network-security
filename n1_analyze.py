"""Task 6 (full N1) analysis. Rules: n1_prereg.md (written before any recording).
Run:  python n1_analyze.py [folder with n1_sessions.csv, n1_windows.csv, n1_flows.csv or .csv.gz]
Writes results_part20_n1.txt, n1_table.csv and n1_test_runs.csv into that folder."""
import os, sys
import numpy as np, pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from zt_engine import TrustEngine

CAP_SESSION, MAX_FEED, BOOT, TARGET_MIN = 200, 50, 2000, 0.92
CONDS, CLASSES, METHODS = ("clean", "moderate"), ("benign", "attack"), ("C0", "C1", "C2", "C2*")


def qhat(s, a):
    n = len(s)
    k = int(np.ceil((n + 1) * (1 - a)))
    return np.inf if (n == 0 or k > n) else float(np.sort(s)[k - 1])


def even(df, n):
    return df if len(df) <= n else df.iloc[np.linspace(0, len(df) - 1, n).astype(int)]


def wilson(k, n, z=1.96):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def boot(num, den):
    num, den = np.asarray(num, float), np.asarray(den, float)
    keep = den > 0
    num, den = num[keep], den[keep]
    if len(den) == 0:
        return np.nan, np.nan, np.nan
    i = np.random.default_rng(0).integers(0, len(den), (BOOT, len(den)))
    r = num[i].sum(1) / den[i].sum(1)
    return num.sum() / den.sum(), float(np.quantile(r, 0.025)), float(np.quantile(r, 0.975))


def features(w, cols):
    X = pd.DataFrame({"rtt": np.log10(w.hs_rtt_ms.clip(lower=0.01)),
                      "jit": np.log10(w.hs_jitter_ms.fillna(0) + 1),
                      "retr": w.retrans / w.tcp_pkts.clip(lower=1)})
    return X[cols].values


def main(folder):
    path = lambda n: os.path.join(folder, n)
    S = pd.read_csv(path("n1_sessions.csv")).drop_duplicates("session", keep="last")
    W = pd.read_csv(path("n1_windows.csv")).drop_duplicates(["session", "window"], keep="last")
    F = pd.read_csv(path("n1_flows.csv") if os.path.exists(path("n1_flows.csv")) else path("n1_flows.csv.gz"),
                    usecols=["session", "window", "Time", "p_raw", "p_cal", "p_old"])
    W = W[W.session.isin(S.session)].merge(S[["session", "cond", "class", "type", "split"]], on="session")
    F = F[F.session.isin(S.session)].merge(S[["session", "cond", "class", "type", "split"]], on="session")
    log = []
    def say(t=""):
        print(t)
        log.append(str(t))
    say("TASK 6 - full N1 (rules in n1_prereg.md)")
    say(f"sessions {len(S)} | windows {len(W)} | saved flows {len(F)}")
    say("sessions per condition x class x split: " + str(S.groupby(["cond", "class", "split"]).size().to_dict()))

    # condition estimator: fitted on calibration windows only
    say("\nCONDITION ESTIMATOR (logistic regression, fitted on calibration windows, scored on test windows)")
    have = W.hs_n > 0
    est_col = {}
    for name, cols in (("three features", ["rtt", "jit", "retr"]), ("handshake time only", ["rtt"])):
        tr, te = W[have & (W.split == "cal")], W[have & (W.split == "test")]
        m = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)).fit(features(tr, cols), tr.cond)
        pred = m.predict(features(te, cols))
        acc, lo, hi = boot(pd.Series(pred == te.cond.values).groupby(te.session.values).sum(), te.groupby("session").size())
        say(f"  {name:20s} accuracy {acc:.3f} [{lo:.3f}, {hi:.3f}] on {len(te)} windows")
        say("    by true condition: " + ", ".join(f"{c} {np.mean(pred[te.cond.values == c] == c):.3f}" for c in CONDS))
        if name == "three features":
            W.loc[have, "est"] = m.predict(features(W[have], cols))
    say("  test windows without any handshake, by type: " +
        ", ".join(f"{t} {1 - g.hs_n.gt(0).mean():.2f}" for t, g in W[W.split == "test"].groupby("type")))
    W = W.sort_values(["session", "window"])
    W["est_used"] = W.groupby("session")["est"].ffill()          # no handshake yet -> NaN -> pooled thresholds
    est = {(r.session, r.window): r.est_used for r in W.itertuples()}

    def run_model(score, label):
        say(f"\n================ {label} ================")
        capped = pd.concat([even(g.sort_values("Time"), CAP_SESSION) for _, g in F.groupby("session")])
        cal, test = capped[capped.split == "cal"], capped[capped.split == "test"].copy()
        for c in CONDS:
            for k in CLASSES:
                n = int(((cal.cond == c) & (cal["class"] == k)).sum())
                say(f"  calibration flows {c:8s} {k:6s} {n:6d}" + ("" if n >= 100 else "   BELOW 100: record more before using results"))
        rows, runs = [], []
        for alpha in (0.05, 0.01):
            Q = {}
            for g, sub in (("clean", cal[cal.cond == "clean"]), ("moderate", cal[cal.cond == "moderate"]), ("pooled", cal)):
                Q[g] = (qhat(sub.loc[sub["class"] == "benign", score].values, alpha),
                        qhat(1 - sub.loc[sub["class"] == "attack", score].values, alpha))
            say(f"\nalpha {alpha}: thresholds (q_ben, q_att) " + ", ".join(f"{g} ({a:.4f}, {b:.4f})" for g, (a, b) in Q.items()))

            def group(method, sess, win, cond):
                if method == "C0":
                    return "clean"
                if method == "C1":
                    return "pooled"
                if method == "C2*":
                    return cond
                e = est.get((sess, win))
                return e if isinstance(e, str) else "pooled"

            def sets(df, method):
                gs = [group(method, s, w, c) for s, w, c in zip(df.session, df.window, df.cond)]
                qb = np.array([Q[g][0] for g in gs])
                qa = np.array([Q[g][1] for g in gs])
                p = df[score].values
                return p <= qb, (1 - p) <= qa

            for method in METHODS:
                ib, ia = sets(test, method)
                test["cov"] = np.where(test["class"] == "attack", ia, ib).astype(int)
                test["size"] = ib.astype(int) + ia.astype(int)
                allb, alla = sets(F[F.split == "test"], method)
                ev = F[F.split == "test"].assign(strong=alla & ~allb)
                out = []
                for sess, g in W[W.split == "test"].groupby("session"):
                    meta = g.iloc[0]
                    fl = ev[ev.session == sess].sort_values("Time")
                    out.append(dict(session=sess, cond=meta.cond, cls=meta["class"], type=meta["type"], **replay(g, fl, score)))
                R = pd.DataFrame(out)
                runs.append(R.assign(method=method, alpha=alpha))
                for c in CONDS:
                    for k in CLASSES:
                        t = test[(test.cond == c) & (test["class"] == k)].groupby("session")
                        cov = boot(t["cov"].sum(), t.size())
                        size = boot(t["size"].sum(), t.size())
                        r = R[(R.cond == c) & (R.cls == k)]
                        row = dict(score=score, alpha=alpha, method=method, cond=c, cls=k, coverage=cov[0], cov_lo=cov[1],
                                   cov_hi=cov[2], set_size=size[0], size_lo=size[1], size_hi=size[2], sessions=len(r))
                        if k == "benign":
                            n_blk, n_act = int(r.blocked.sum()), int(r.acted.sum())
                            lo, hi = wilson(n_blk, len(r))
                            row.update(false_blocks=n_blk, fb_lo=lo, fb_hi=hi, false_actions=n_act)
                        else:
                            leak = boot(r.leak, np.ones(len(r)))
                            row.update(leak=leak[0], leak_lo=leak[1], leak_hi=leak[2], never_blocked=int((~r.blocked).sum()))
                        rows.append(row)
        # reference: the current live rule
        ev = F[F.split == "test"].assign(strong=F[F.split == "test"]["p_cal" if score == "p_raw" else score] >= 0.5)
        out = []
        for sess, g in W[W.split == "test"].groupby("session"):
            meta = g.iloc[0]
            out.append(dict(session=sess, cond=meta.cond, cls=meta["class"], type=meta["type"],
                            **replay(g, ev[ev.session == sess].sort_values("Time"), "p_cal" if score == "p_raw" else score)))
        live = pd.DataFrame(out)
        runs.append(live.assign(method="live p>=0.5", alpha=np.nan))

        T = pd.DataFrame(rows)
        for alpha in (0.05, 0.01):
            say(f"\nCOVERAGE and SET SIZE, alpha {alpha} (target {1 - alpha:.2f})")
            for r in T[T.alpha == alpha].itertuples():
                say(f"  {r.method:3s} {r.cond:8s} {r.cls:6s} coverage {r.coverage:.3f} [{r.cov_lo:.3f}, {r.cov_hi:.3f}]"
                    f"  set size {r.set_size:.3f} [{r.size_lo:.3f}, {r.size_hi:.3f}]")
            say(f"\nFALSE BLOCKS (benign test sessions) and LEAK (attack test sessions), alpha {alpha}")
            for r in T[T.alpha == alpha].itertuples():
                if r.cls == "benign":
                    say(f"  {r.method:3s} {r.cond:8s} false blocks {int(r.false_blocks)}/{r.sessions} [{r.fb_lo:.2f}, {r.fb_hi:.2f}]"
                        f"  any action {int(r.false_actions)}/{r.sessions}")
                else:
                    say(f"  {r.method:3s} {r.cond:8s} leak {r.leak:.3f} [{r.leak_lo:.3f}, {r.leak_hi:.3f}]  never blocked {int(r.never_blocked)}/{r.sessions}")
        say("\nREFERENCE: current live rule (p >= 0.5, no conformal sets)")
        for c in CONDS:
            b, a = live[(live.cond == c) & (live.cls == "benign")], live[(live.cond == c) & (live.cls == "attack")]
            say(f"  {c:8s} false blocks {int(b.blocked.sum())}/{len(b)} | leak {a.leak.mean():.3f} | never blocked {int((~a.blocked).sum())}/{len(a)}")
        say("  never blocked by attack type: " + str(live[(live.cls == "attack") & ~live.blocked].groupby(["cond", "type"]).size().to_dict()))

        A = T[T.alpha == 0.05]
        miss = lambda m: bool((A[A.method == m].cov_hi < 0.95).any())
        c2_ok = bool((A[A.method == "C2"].coverage >= TARGET_MIN).all())
        fb = lambda m: int(A[(A.method == m) & (A.cls == "benign")].false_blocks.sum())
        if not miss("C0") and not miss("C1"):
            verdict = "POOLED SUFFICIENT (neither C0 nor C1 misses the target in any cell)"
        elif c2_ok and fb("C2") <= fb("C1"):
            verdict = "N1 SHOWN"
        else:
            verdict = "MIXED - report as it is"
        say(f"\nPRE-SET VERDICT at alpha 0.05: {verdict}")
        say(f"  C0 misses a cell: {miss('C0')} | C1 misses a cell: {miss('C1')} | C2 >= {TARGET_MIN} in all cells: {c2_ok}"
            f" | benign false blocks C1 {fb('C1')}, C2 {fb('C2')}")
        return T, pd.concat(runs).assign(score=score)

    def replay(g, fl, score):
        eng = TrustEngine(send=False)
        blocked_at, acted = None, False
        n_by_w = dict(zip(g.window, g.n_flows))
        by_w = {w: x for w, x in fl[fl.strong].groupby("window")}
        for w in sorted(n_by_w):
            strong = by_w[w][score].values if w in by_w else np.array([])
            if len(strong) > MAX_FEED:
                strong = strong[np.linspace(0, len(strong) - 1, MAX_FEED).astype(int)]
            for p in (list(strong) if len(strong) else [0.0]):
                _, st, _ = eng.update("h", float(p))
                acted = acted or st in ("limited", "blocked")
                if st == "blocked" and blocked_at is None:
                    blocked_at = w
        total = sum(n_by_w.values())
        leak = 1.0 if blocked_at is None or total == 0 else sum(v for w, v in n_by_w.items() if w <= blocked_at) / total
        return {"blocked": blocked_at is not None, "acted": acted, "leak": leak, "block_window": blocked_at}

    T, runs = run_model("p_raw", "PRIMARY: current live model")
    if F.p_old.notna().all():
        T2, runs2 = run_model("p_old", "SECONDARY: model from before the first N1 retraining")
        T, runs = pd.concat([T, T2]), pd.concat([runs, runs2])
    else:
        say("\nSecondary model scores are missing, so the secondary tables were not made.")
    say("\nLimits: impairment only on the sender's outgoing side; two conditions far apart; flows in a session are not"
        " independent; one VM; replay, not live blocking; 12 test sessions per class and condition.")
    T.to_csv(path("n1_table.csv"), index=False)
    runs.to_csv(path("n1_test_runs.csv"), index=False)
    open(path("results_part20_n1.txt"), "w").write("\n".join(log) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
