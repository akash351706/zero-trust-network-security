import itertools, time
from collections import deque
from pathlib import Path
import numpy as np, pandas as pd

LAM_UP, W, K, P_CONF, TAU_H = 0.98, 20, 3, 0.90, 0.60
BUDGETS = [0.0001, 0.0005, 0.001, 0.005]
THETAS = [0.5, 0.7, 0.9, 0.95, 0.99, 0.999]
ENT = list(itertools.product([0.5, 0.7, 0.85, 0.95], [0.1, 0.2, 0.3, 0.4]))
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))

d = pd.read_pickle("data/scores/scores_valtest.pkl").sort_values("Time", kind="stable").reset_index(drop=True)
d["attack"] = d["y"] != "Benign"
val, test = d[d.split == "val"].reset_index(drop=True), d[d.split == "test"].reset_index(drop=True)

def entity_blocked(df, lam_down, tau_l):
    ip = df["SrcIP"].to_numpy(); p = df["p_cal"].to_numpy()
    te, win, blk = {}, {}, {}
    out = np.zeros(len(df), dtype=bool)
    for i in range(len(df)):
        a = ip[i]; T = 1.0 - p[i]; cur = te.get(a, 1.0)
        cur = (lam_down if T < cur else LAM_UP) * cur + (1 - (lam_down if T < cur else LAM_UP)) * T
        te[a] = cur
        w = win.get(a)
        if w is None: w = win[a] = deque(maxlen=W)
        w.append(p[i] >= P_CONF)
        b = blk.get(a, False)
        if b:
            if cur >= TAU_H: b = False
        elif cur < tau_l and sum(w) >= K: b = True
        blk[a] = b; out[i] = b
    return out

def metrics(df, blocked):
    att = df["attack"].to_numpy(); ben = ~att
    frac = df.groupby("SrcIP")["attack"].agg(["mean", "size"])
    bad = set(frac.index[(frac["mean"] >= 0.5) & (frac["size"] >= 20)])
    from_bad = df["SrcIP"].isin(bad).to_numpy()
    wrong = blocked & ben & ~from_bad
    return {"attack_blocked": blocked[att].mean(), "benign_wrong": wrong.sum() / ben.sum(),
            "innocent_ips": df.loc[wrong, "SrcIP"].nunique()}

say("Computing entity states (val and test)...")
EV = {e: entity_blocked(val, *e) for e in ENT}
ET = {e: entity_blocked(test, *e) for e in ENT}
pv, pt = val["p_cal"].to_numpy(), test["p_cal"].to_numpy()

cands = []
for th in THETAS:
    cands.append(("Per-flow", f"theta={th}", pv >= th, pt >= th))
for e in ENT:
    cands.append(("Entity only", f"lam_down={e[0]}, tau_l={e[1]}", EV[e], ET[e]))
    for th in THETAS[2:]:
        cands.append(("Hybrid", f"lam_down={e[0]}, tau_l={e[1]}, drop p>={th}", EV[e] | (pv >= th), ET[e] | (pt >= th)))

rows = []
for B in BUDGETS:
    for pol in ["Per-flow", "Entity only", "Hybrid"]:
        best = None
        for name, lab, bv, bt in cands:
            if name != pol: continue
            mv = metrics(val, bv)
            if mv["benign_wrong"] <= B and (best is None or mv["attack_blocked"] > best[0]["attack_blocked"]):
                best = (mv, lab, bt)
        if best is None:
            rows.append({"budget": B, "policy": pol, "setting": "no setting meets the budget", "attack blocked": np.nan,
                         "benign wrongly blocked": np.nan, "innocent IPs": np.nan}); continue
        mt = metrics(test, best[2])
        rows.append({"budget": B, "policy": pol, "setting": best[1], "attack blocked": mt["attack_blocked"],
                     "benign wrongly blocked": mt["benign_wrong"], "innocent IPs": mt["innocent_ips"]})
R = pd.DataFrame(rows)
say(f"\nTEST results for each false-block budget B (settings chosen on VAL)  [{time.time()-t0:.0f} s]")
say(R.to_string(index=False, float_format=lambda x: f"{x:.5f}"))

rng = np.random.default_rng(0)
tp = test
GROUP = {"DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS", "DDoS": "DDoS",
         "PortScan": "PortScan", "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce"}
benign_p = tp.loc[~tp["attack"], "p_cal"].to_numpy()
def stream_leak(p_stream, is_att, lam_down, tau_l, theta, use_entity):
    te, win, blk, leaked = 1.0, deque(maxlen=W), False, 0
    for i, p in enumerate(p_stream):
        if use_entity:
            T = 1 - p; lam = lam_down if T < te else LAM_UP; te = lam * te + (1 - lam) * T
            win.append(p >= P_CONF)
            if blk:
                if te >= TAU_H: blk = False
            elif te < tau_l and sum(win) >= K: blk = True
        dropped = blk or (theta is not None and p >= theta)
        if is_att[i] and not dropped: leaked += 1
    return leaked
say("\nStealthy attacker (attack flows = f of 1000 flows): median attack flows that get through; lower is better")
say("Hybrid uses the hybrid setting chosen for budget 0.001. Per-flow uses its budget-0.001 theta.")
sel = {r["policy"]: r["setting"] for r in rows if r["budget"] == 0.001}
def parse(s):
    out = {"lam": 0.7, "tau": 0.3, "theta": None}
    for part in s.split(", "):
        k, v = (part.split("=") if "=" in part else (None, None))
        if part.startswith("drop p>="): out["theta"] = float(part.split(">=")[1])
        elif k == "lam_down": out["lam"] = float(v)
        elif k == "tau_l": out["tau"] = float(v)
        elif k == "theta": out["theta"] = float(v)
    return out
pf, en, hy = parse(sel["Per-flow"]), parse(sel["Entity only"]), parse(sel["Hybrid"])
tab = []
for cls in ["DoS", "DDoS", "PortScan", "BruteForce"]:
    ap = tp.loc[tp["Orig"].map(GROUP) == cls, "p_cal"].to_numpy()
    for f in [0.02, 0.05, 0.10]:
        res = {"Per-flow": [], "Entity only": [], "Hybrid": []}
        for _ in range(100):
            ia = rng.random(1000) < f
            ps = np.where(ia, rng.choice(ap, 1000), rng.choice(benign_p, 1000))
            res["Per-flow"].append(stream_leak(ps, ia, 0, 0, pf["theta"], False))
            res["Entity only"].append(stream_leak(ps, ia, en["lam"], en["tau"], None, True))
            res["Hybrid"].append(stream_leak(ps, ia, hy["lam"], hy["tau"], hy["theta"], True))
        tab.append({"attack type": cls, "f": f, **{k: float(np.median(v)) for k, v in res.items()}})
say(pd.DataFrame(tab).to_string(index=False))
say(f"\nDone in {time.time()-t0:.0f} s")
R.to_csv("results_part7_policy.csv", index=False)
Path("results_part7_policy.txt").write_text("\n".join(log), encoding="utf-8")