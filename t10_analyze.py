"""Item 10 analysis. Rules: t10_prereg.md (committed before any recording).
    python t10_analyze.py [folder]
Reads t10_sessions.csv, t10_windows.csv, t10_flows.csv.gz. Writes t10_runs.csv and results_part40_item10.txt."""
import os, sys, types
from collections import deque
import numpy as np, pandas as pd
from scipy.stats import binomtest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zt_engine
from zt_engine import TrustEngine

MIN_P, MAX_FEED = 0.5, 50
CLOCK = [0.0]
zt_engine.time = types.SimpleNamespace(monotonic=lambda: CLOCK[0])


class Full:
    def __init__(self):
        self.e = TrustEngine(send=False)

    def window(self, feed, t):
        CLOCK[0] = t
        acted = False
        for p in feed:
            _, st, _ = self.e.update("h", float(p))
            acted |= st in ("limited", "blocked")
        return st == "blocked", acted


class Mixed(Full):                 # same engine and constants; it is fed every flow, not only the strong ones
    pass


class First:                       # B2: first flow with p >= 0.5
    def __init__(self):
        self.on = False

    def window(self, feed, t):
        self.on |= any(p >= 0.5 for p in feed)
        return self.on, self.on


class Gate:                        # B4: 3 of the last 20 fed scores >= 0.9
    def __init__(self):
        self.on, self.h = False, deque(maxlen=20)

    def window(self, feed, t):
        for p in feed:
            self.h.append(p >= 0.9)
            self.on |= sum(self.h) >= 3
        return self.on, self.on


class Timer:                       # full decides the block; a fixed timer releases it; then a fresh state
    def __init__(self, hold):
        self.hold, self.e, self.since = hold, Full(), None

    def window(self, feed, t):
        if self.since is not None:
            if t - self.since < self.hold:
                return True, True
            self.since, self.e = None, Full()
        blocked, acted = self.e.window(feed, t)
        if blocked:
            self.since = t
        return blocked, acted


def feeds(flows, nwin, mixed=False):
    by = {w: g.sort_values("Time")["p_cal"].values for w, g in flows.groupby("window")}
    out = []
    for w in range(nwin):
        ps = by.get(w, np.array([]))
        # mixed: every flow is evidence and one below 0.5 counts as normal (0.0)
        strong = np.where(ps >= MIN_P, ps, 0.0) if mixed else ps[ps >= MIN_P]
        if len(strong) > MAX_FEED:
            strong = strong[np.linspace(0, len(strong) - 1, MAX_FEED).astype(int)]
        out.append(list(strong) if len(strong) else [0.0])
    return out


def main(folder):
    path = lambda f: os.path.join(folder, f)
    S = pd.read_csv(path("t10_sessions.csv"))
    W = pd.read_csv(path("t10_windows.csv"))
    F = pd.read_csv(path("t10_flows.csv.gz"), usecols=["session", "window", "Time", "p_cal"])
    flows = {s: g for s, g in F.groupby("session")}
    none = F.iloc[0:0]
    rows, rec, empty = [], [], []
    for s in S.to_dict("records"):
        t = W[W.session == s["session"]].sort_values("window")["t"].values
        g = flows.get(s["session"], none)
        if not len(g):
            empty.append(s["session"])
        fd, fm = feeds(g, len(t)), feeds(g, len(t), mixed=True)
        if s["part"] != "recovery":
            ps = g["p_cal"]
            for name, e in (("full", Full()), ("mixed", Mixed()), ("B2", First()), ("B4", Gate())):
                res = [e.window(f, t[i]) for i, f in enumerate(fm if name == "mixed" else fd)]
                first = next((i for i, (b, _) in enumerate(res) if b), None)
                rows.append({"session": s["session"], "part": s["part"], "type": s["type"], "level": s["level"],
                             "net": s["net"], "rule": name, "blocked": int(first is not None),
                             "acted": int(any(a for _, a in res)), "block_window": first, "flows": len(g),
                             "share_p50": float((ps >= 0.5).mean()) if len(ps) else 0.0,
                             "share_p90": float((ps >= 0.9).mean()) if len(ps) else 0.0})
        else:
            start, stop = s["attack_start"], s["attack_end"]
            for name, e in (("full", Full()), ("mixed", Mixed()), ("timer60", Timer(60)), ("timer120", Timer(120))):
                state = [e.window(f, t[i])[0] for i, f in enumerate(fm if name == "mixed" else fd)]
                first = next((i for i, b in enumerate(state) if b and t[i] >= start), None)
                let, total, release = 0.0, 0.0, None
                if first is not None:
                    for i in range(first + 1, len(t)):
                        d = min(t[i], stop) - t[i - 1]
                        if d > 0:
                            total += d
                            let += 0.0 if state[i - 1] else d
                    release = next((t[i] - stop for i in range(first, len(t)) if t[i] >= stop and not state[i]), None)
                rec.append({"session": s["session"], "type": s["type"], "rule": name,
                            "block_after_s": None if first is None else round(t[first] - start, 1),
                            "attack_s_after_block": round(total, 1), "let_through_s": round(let, 1),
                            "held_share": round(1 - let / total, 4) if total else None,
                            "release_after_stop_s": None if release is None else round(release, 1),
                            "observed_after_stop_s": round(t[-1] - stop, 1)})
    R, Q = pd.DataFrame(rows), pd.DataFrame(rec)
    pd.concat([R, Q], ignore_index=True).to_csv(path("t10_runs.csv"), index=False)

    out = []
    def say(x=""):
        print(x); out.append(x)
    say("ITEM 10 - noisy normal hosts and release after a block (rules in t10_prereg.md)")
    say(f"sessions {len(S)} | without any flow {len(empty)} {empty} | saved flows {len(F)}")
    N = R[R.part == "normal"]
    ben = N.pivot(index="session", columns="rule", values="blocked")
    act = N.pivot(index="session", columns="rule", values="acted")
    say(f"\nPART A, noisy normal sessions: {len(ben)}")
    rules = ("full", "mixed", "B2", "B4")
    for r in rules:
        k = int(ben[r].sum())
        ci = binomtest(k, len(ben)).proportion_ci(method="wilson")
        say(f"  {r:5s} blocked {k}/{len(ben)} [{ci.low:.3f}, {ci.high:.3f}] | any action {int(act[r].sum())}")
    tests = []
    for x, r in (("full", "B2"), ("full", "B4"), ("mixed", "B2"), ("mixed", "full")):
        only_r = int(((ben[r] == 1) & (ben[x] == 0)).sum()); only_x = int(((ben[x] == 1) & (ben[r] == 0)).sum())
        p = binomtest(only_x, only_x + only_r, 0.5).pvalue if only_x + only_r else 1.0
        tests.append([x, r, p, only_r, only_x])
    adj, prev = [0.0] * len(tests), 0.0
    for rank, i in enumerate(sorted(range(len(tests)), key=lambda i: tests[i][2])):
        prev = max(prev, min(1.0, (len(tests) - rank) * tests[i][2]))
        adj[i] = prev
    verdict = {}
    for (x, r, p, only_r, only_x), a in zip(tests, adj):
        if ben[x].sum() == 0 and ben[r].sum() == 0:
            v = "NOT TESTABLE"
        elif ben[x].sum() < ben[r].sum() and a < 0.05:
            v = "PASS"
        else:
            v = "NOT SHOWN"
        verdict[(x, r)] = v
        say(f"  {x} against {r}: only {r} blocked {only_r}, only {x} blocked {only_x}, p {p:.3g}, Holm {a:.3g} -> {v}")
    say("\n  by habit (sessions blocked; share of saved flows scoring >= 0.5 / >= 0.9)")
    for (typ, level, net), g in N.groupby(["type", "level", "net"]):
        f = g[g.rule == "full"]
        say(f"  {typ:7s} {level:5s} {net:8s} " + " | ".join(f"{r} {int(g[g.rule == r].blocked.sum())}/{len(f)}" for r in rules)
            + f"   p>=0.5 {f.share_p50.mean():.3f}  p>=0.9 {f.share_p90.mean():.3f}")
    say("\n  cost side, light and hidden attacks (sessions blocked)")
    for (typ, level, net), g in R[R.part != "normal"].groupby(["type", "level", "net"]):
        f = g[g.rule == "full"]
        say(f"  {typ:8s} {level:5s} {net:8s} " + " | ".join(f"{r} {int(g[g.rule == r].blocked.sum())}/{len(f)}" for r in rules)
            + f"   p>=0.5 {f.share_p50.mean():.3f}  p>=0.9 {f.share_p90.mean():.3f}")
    say("\nPART B, release after a block (seconds)")
    say(Q.drop(columns=["type"]).to_string(index=False))
    f = Q[Q.rule == "full"]
    r1 = bool((f.held_share >= 0.95).all())
    r2 = bool(f.release_after_stop_s.notna().all() and (f.release_after_stop_s <= 101).all())
    say(f"\n  R1 (held at least 95% of the remaining attack time in all {len(f)} sessions): {'PASS' if r1 else 'FAIL'}")
    say(f"  R2 (released within 101 s of the stop in all {len(f)} sessions): {'PASS' if r2 else 'FAIL'}")
    m = Q[Q.rule == "mixed"]
    m1 = bool((m.held_share >= 0.95).all())
    better = verdict[("mixed", "full")] == "PASS" and m1
    say(f"  mixed held at least 95% in all {len(m)} sessions: {'yes' if m1 else 'no'}")
    say(f"\n  IMPROVEMENT OF THE NEW RULE OVER full (fewer normal blocks, attackers held): {'SHOWN' if better else 'NOT SHOWN'}")
    say("\nLimits: as listed in t10_prereg.md.")
    with open(path("results_part40_item10.txt"), "w") as fh:
        fh.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
