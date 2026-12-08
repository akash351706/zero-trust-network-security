import itertools, time
from collections import deque
from pathlib import Path
import numpy as np, pandas as pd

LAM_UP, W, K, P_CONF, TAU_H, TAU_R = 0.98, 20, 3, 0.90, 0.60, 0.70
BUDGET = 0.001
t0 = time.time()
d = pd.read_pickle("data/scores/scores_valtest.pkl")
d = d.sort_values("Time", kind="stable").reset_index(drop=True)
d["attack"] = d["y"] != "Benign"
log = []
def say(s=""):
    print(s); log.append(str(s))

def run(df, lam_down, tau_l):
    ip = df["SrcIP"].to_numpy(); p = df["p_cal"].to_numpy()
    te, win, blocked = {}, {}, {}
    act = np.zeros(len(df), dtype=np.int8)
    for i in range(len(df)):
        a = ip[i]; T = 1.0 - p[i]
        cur = te.get(a, 1.0)
        lam = lam_down if T < cur else LAM_UP
        cur = lam * cur + (1 - lam) * T
        te[a] = cur
        w = win.get(a)
        if w is None: w = win[a] = deque(maxlen=W)
        w.append(p[i] >= P_CONF)
        b = blocked.get(a, False)
        if b:
            if cur >= TAU_H: b = False
        elif cur < tau_l and sum(w) >= K:
            b = True
        blocked[a] = b
        act[i] = 2 if b else (1 if cur < TAU_R else 0)
    return act

def metrics(df, act):
    ben = ~df["attack"].to_numpy(); att = df["attack"].to_numpy()
    frac = df.groupby("SrcIP")["attack"].agg(["mean", "size"])
    bad_ips = set(frac.index[(frac["mean"] >= 0.5) & (frac["size"] >= 20)])
    from_bad = df["SrcIP"].isin(bad_ips).to_numpy()
    blocked = act == 2; limited = act == 1
    ben_wrong = (blocked & ben & ~from_bad).sum()
    ips_blocked = df.loc[blocked & ~from_bad, "SrcIP"].nunique()
    return {"attack flows blocked": blocked[att].mean(), "attack flows blocked or limited": (blocked | limited)[att].mean(),
            "benign flows wrongly blocked (non-attacker IPs)": ben_wrong / ben.sum(),
            "innocent IPs ever blocked": int(ips_blocked), "bad_ips": bad_ips}

def perflow(df): return np.where(df["p_cal"].to_numpy() >= 0.5, 2, 0).astype(np.int8)

val, test = d[d.split == "val"].reset_index(drop=True), d[d.split == "test"].reset_index(drop=True)

say("Tuning on VAL (grid over lambda_down and block threshold tau_l); budget: wrongly blocked benign flows <= %.2f%%" % (BUDGET * 100))
say(f"{'lam_down':>9}{'tau_l':>7}{'atk blocked':>13}{'atk blk|lim':>13}{'benign wrong':>14}{'innocent IPs':>14}")
best = None
for lam_down, tau_l in itertools.product([0.5, 0.7, 0.85], [0.2, 0.3, 0.4]):
    m = metrics(val, run(val, lam_down, tau_l))
    say(f"{lam_down:>9}{tau_l:>7}{m['attack flows blocked']:>13.4f}{m['attack flows blocked or limited']:>13.4f}"
        f"{m['benign flows wrongly blocked (non-attacker IPs)']:>14.5f}{m['innocent IPs ever blocked']:>14}")
    if m["benign flows wrongly blocked (non-attacker IPs)"] <= BUDGET and (best is None or m["attack flows blocked"] > best[0]):
        best = (m["attack flows blocked"], lam_down, tau_l)
if best is None: best = (0, 0.7, 0.3)
_, LAM_DOWN, TAU_L = best
say(f"\nChosen on VAL: lambda_down={LAM_DOWN}, tau_l={TAU_L}  ({time.time()-t0:.0f} s)")

say("\n=== TEST results ===")
rows = {}
for name, act in [("Per-flow block (p>=0.5)", perflow(test)), ("Entity trust (ours)", run(test, LAM_DOWN, TAU_L))]:
    rows[name] = metrics(test, act)
tab = pd.DataFrame({k: {m: v for m, v in r.items() if m != "bad_ips"} for k, r in rows.items()})
say(tab.to_string(float_format=lambda x: f"{x:.5f}"))
say(f"(attacker IPs in test: {sorted(rows['Entity trust (ours)']['bad_ips'])})")

act = run(test, LAM_DOWN, TAU_L); test["act"] = act
bad = rows["Entity trust (ours)"]["bad_ips"]
say("\nFirst-block timing for each attacker IP (test). Later attack types are already covered because the IP stays blocked.")
for ipx in sorted(bad):
    g = test[test["SrcIP"] == ipx]
    first_att = g[g["attack"]].index.min()
    blk = g[(g["act"] == 2) & (g.index >= first_att)]
    j = blk.index[0] if len(blk) else None
    before = g[(g.index >= first_att) & ((g.index < j) if j is not None else True) & g["attack"]]
    say(f"{ipx}: first attack flow at {g.loc[first_att, 'Time']}, first block at {g.loc[j, 'Time'] if j is not None else 'never'}; "
        f"{len(before)} attack flows passed before the block ({len(before) / g['attack'].sum():.4%} of its {int(g['attack'].sum()):,} attack flows)")
    say(f"   benign flows from this IP dropped as collateral: {int(((g['act'] == 2) & ~g['attack']).sum())} of {int((~g['attack']).sum())}")
say("Caveat: CICIDS2017 has one attacker IP in this period, so this timing is a single data point; the Mininet testbed (many attackers, slow attacks) tests it properly.")

Path("data/scores").mkdir(exist_ok=True)
test[["Time", "SrcIP", "y", "Orig", "p_cal", "act"]].to_pickle("data/scores/test_entity_actions.pkl")
say(f"\nDone in {time.time()-t0:.0f} s")
Path("results_part5_entity.txt").write_text("\n".join(log), encoding="utf-8")