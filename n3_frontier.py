"""N3 evasion frontier tool (plan Task 1).
Definition: one 'flow' = one score fed to the trust engine (zt_engine.TrustEngine.update).
The live scorer feeds only strong flows (p>=0.5) plus one 0.0 step for an empty window, so
shares here are shares of engine steps, not of packets.
Scores: attack flow has trust score ta (confident-attack when 1-ta >= CONF), benign flow tb."""
import sys, random, csv
from collections import deque
LD, LU, BLK, LIM, K, W, CONF = 0.85, 0.98, 0.4, 0.7, 3, 20, 0.9

def step_te(te, t):
    lam = LD if t < te else LU
    return lam * te + (1 - lam) * t

def first_block(pat, ta=0.1, tb=0.95, te0=0.8, n=100000, k=K, w=W, blk=BLK):
    """Index (1-based) of the first block under the engine rule, or None. pat repeats."""
    te, h, conf = te0, deque(maxlen=w), (1 - ta) >= CONF - 1e-12
    for i in range(n):
        a = pat[i % len(pat)]
        te = step_te(te, ta if a else tb)
        h.append(bool(a) and conf)
        if te < blk and sum(h) >= k:
            return i + 1
    return None

def engine_first_block(pat, ta=0.1, tb=0.95, n=2000, te0=0.8):
    """Same question asked of the real TrustEngine (live start trust is 1.0; plan tests use 0.8)."""
    from zt_engine import TrustEngine
    e = TrustEngine(send=False)
    e.te["10.0.0.9"] = te0
    for i in range(n):
        a = pat[i % len(pat)]
        _, st, _ = e.update("10.0.0.9", 1 - (ta if a else tb))
        if st == "blocked":
            return i + 1
    return None

def f_trust(tau, ta=0.1, tb=0.95, ld=LD, lu=LU):
    """v5 formula: largest m/(m+r) whose lowest cycle state stays >= tau (single-run bursts m, gaps r)."""
    best = (0.0, None)
    for m in range(1, 9):
        for r in range(0, 400):
            x = (tb * (1 - lu ** r) + ta * (1 - ld ** m) * lu ** r) / (1 - ld ** m * lu ** r)
            y = ta + (x - ta) * ld ** m
            if y >= tau and m / (m + r) > best[0]:
                best = (m / (m + r), (m, r))
    return best

def f_gate(k=K, w=W):
    return (k - 1) / w

def tests():
    A, B = [1], [0]
    comp = (A + B * 5) * 6 + (A + B * 6) + (A + B * 5) * 6
    cases = [("attack only", A, 6, True), ("1 attack + 5 benign", A + B * 5, 157, True),
             ("1 attack + 6 benign", A + B * 6, None, True), ("composite 13/79", comp, None, True)]
    ok = True
    for name, p, want, _ in cases:
        got = first_block(p)
        good = got == want
        ok &= good
        print(f"{name:22s} share={sum(p)/len(p):.4f} first_block={got} expected={want} {'OK' if good else 'FAIL'}")
    e = engine_first_block(A)
    print("real engine, attack only: blocked on flow", e, "OK" if e == 6 else "FAIL")
    ok &= (e == 6)
    random.seed(1)
    for _ in range(200):
        p = [random.random() < 0.3 for _ in range(random.randint(3, 40))]
        if not any(p): continue
        ok &= first_block(p, n=1500) == engine_first_block(p, n=1500)
    print("random patterns agree with real engine (200 cases):", ok)
    print("formula f_trust(0.4) =", f_trust(0.4), " f_gate =", f_gate(), " f* =", max(f_trust(0.4)[0], f_gate()))
    return ok


def feasible(pat, mode="block", ta=0.1, tb=0.95, k=K, w=W):
    """Periodic pattern, attacker starts with trust built up (te0=tb). True if never blocked
    (mode 'block') or never rate-limited (mode 'limit') at any step until the cycle has converged."""
    te, h, conf = tb, deque(maxlen=w), (1 - ta) >= CONF - 1e-12
    P, last = len(pat), None
    for c in range(60):
        for a in pat:
            te = step_te(te, ta if a else tb)
            h.append(bool(a) and conf)
            if mode == "block":
                if te < BLK and sum(h) >= k: return False
            elif te < LIM: return False
        if last is not None and abs(te - last) < 1e-10: break
        last = te
    return True

def search(mode="block", ta=0.1, tb=0.95, periods=(7, 13, 20, 30, 45, 60, 79, 100), iters=4000, seed=0, k=K, w=W):
    """Hill climb over periodic attack patterns: move or add attack flows while the pattern stays unblocked.
    Returns the best share found. It is the best attack found, not a proven maximum."""
    rnd = random.Random(seed)
    best = (0.0, None)
    for P in periods:
        pat = [0] * P
        pat[0] = 1
        if not feasible(pat, mode, ta, tb, k, w): continue
        for _ in range(iters):
            q = pat[:]
            if rnd.random() < 0.5:                       # add an attack flow
                i = rnd.randrange(P)
                if q[i]: continue
                q[i] = 1
            else:                                        # move an attack flow
                ones = [i for i, v in enumerate(q) if v]
                i, j = rnd.choice(ones), rnd.randrange(P)
                if q[j]: continue
                q[i], q[j] = 0, 1
            if sum(q) >= sum(pat) and feasible(q, mode, ta, tb, k, w):
                pat = q
        if sum(pat) / P > best[0]:
            best = (sum(pat) / P, pat)
    return best

def gaps_to_pat(g):
    p = []
    for x in g:
        p += [1] + [0] * x
    return p

def search_gaps(mode="block", ta=0.1, tb=0.95, counts=(6, 10, 13, 16, 20, 26), iters=6000, seeds=(0, 1, 2, 3), k=K, w=W):
    """Search over repeating patterns made of single attack flows separated by benign gaps (any gap sequence).
    Hill climb: shrink a gap, or shift one unit of gap from one place to another, while the pattern stays unblocked.
    Returns (best share, pattern). It is the best attack found, not a proven maximum."""
    best = (0.0, None)
    for G, seed in ((G, s) for G in counts for s in seeds):
        rnd = random.Random(seed * 1000 + G)
        g = next(([x] * G for x in (8, 12, 20, 40, 80, 160) if feasible(gaps_to_pat([x] * G), mode, ta, tb, k, w)), None)
        if g is None: continue
        for _ in range(iters):
            q = g[:]
            i = rnd.randrange(G)
            if rnd.random() < 0.5:
                if q[i] <= 0: continue
                q[i] -= 1
            else:
                j = rnd.randrange(G)
                if q[i] <= 0 or i == j: continue
                q[i] -= 1; q[j] += 1
            if sum(q) <= sum(g) and feasible(gaps_to_pat(q), mode, ta, tb, k, w):
                g = q
        share = G / (G + sum(g))
        if share > best[0]:
            best = (share, gaps_to_pat(g))
    return best


def run(ta=0.1, tb=0.95):
    """Formula, search and simulation for the same scores. Writes n3_frontier_results.csv (+ plot if matplotlib exists)."""
    rows = []
    for name, tau, mode in (("never blocked (trust >= 0.4 or gate shut)", BLK, "block"), ("never rate-limited (trust >= 0.7)", LIM, "limit")):
        ft = f_trust(tau, ta, tb)[0]
        fg = f_gate() if mode == "block" else 0.0
        fs = max(ft, fg)
        share, pat = search_gaps(mode, ta, tb)
        sim = first_block(pat, ta, tb, te0=tb) if mode == "block" else "n/a"
        rows.append([name, ta, tb, round(ft, 4), round(fg, 4), round(fs, 4), round(share, 4), len(pat), sum(pat), sim])
        print(f"{name}: formula f*={fs:.4f} (trust {ft:.4f}, gate {fg:.4f}) | search best={share:.4f} ({sum(pat)} attacks in {len(pat)} flows) | simulation first block={sim}")
    tag = f"ta{ta}_tb{tb}"
    with open(f"n3_frontier_results_{tag}.csv", "w", newline="") as f:
        wr = csv.writer(f)
        wr.writerow(["limit", "ta", "tb", "formula_trust", "formula_gate", "formula_f_star", "search_best", "pattern_len", "pattern_attacks", "sim_first_block"])
        wr.writerows(rows)
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(7, 3.6))
        labels = ["never blocked", "never rate-limited"]
        ax.bar([i - 0.2 for i in range(2)], [r[5] for r in rows], 0.4, label="formula")
        ax.bar([i + 0.2 for i in range(2)], [r[6] for r in rows], 0.4, label="search (best found)")
        ax.set_xticks(range(2)); ax.set_xticklabels(labels); ax.set_ylabel("attack share of flows"); ax.legend()
        ax.set_title(f"N3 evasion limit, ta={ta}, tb={tb}"); fig.tight_layout(); fig.savefig(f"n3_frontier_plot_{tag}.png", dpi=150)
        print(f"saved n3_frontier_plot_{tag}.png")
    except Exception as e:
        print("plot skipped:", e)
    print(f"saved n3_frontier_results_{tag}.csv")

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "test"
    if cmd == "test":
        sys.exit(0 if tests() else 1)
    elif cmd == "run":
        a = [float(x) for x in sys.argv[2:4]] if len(sys.argv) >= 4 else [0.1, 0.95]
        run(*a)
