import time
from collections import deque
from pathlib import Path
import numpy as np, pandas as pd

LAM_DOWN, LAM_UP, TAU_L, TAU_H, TAU_R, W, K, P_CONF = 0.85, 0.98, 0.40, 0.60, 0.70, 20, 3, 0.90
N_FLOWS, RUNS = 1000, 200
FRACS = [0.0, 0.01, 0.02, 0.05, 0.10, 0.20, 0.30, 0.50, 1.0]
CLASSES = ["DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Other"]
rng = np.random.default_rng(0)
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))

d = pd.read_pickle("data/scores/scores_valtest.pkl"); d = d[d.split == "test"]
GROUP = {"DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "DDoS": "DDoS", "PortScan": "PortScan", "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack", "Web Attack - Sql Injection": "WebAttack",
         "Bot": "Other", "Infiltration": "Other"}
benign_p = d.loc[d["y"] == "Benign", "p_cal"].to_numpy()
attack_p = {c: d.loc[d["Orig"].map(GROUP) == c, "p_cal"].to_numpy() for c in CLASSES}
for c in CLASSES:
    say(f"{c:<11} test flows: {len(attack_p[c]):>7,}   mean calibrated attack prob {attack_p[c].mean():.3f}")

def simulate(p_stream):
    te, win, blocked = 1.0, deque(maxlen=W), False
    for i, p in enumerate(p_stream):
        T = 1.0 - p
        lam = LAM_DOWN if T < te else LAM_UP
        te = lam * te + (1 - lam) * T
        win.append(p >= P_CONF)
        if blocked:
            if te >= TAU_H: blocked = False
        elif te < TAU_L and sum(win) >= K:
            return i
    return None

res = []
for c in CLASSES:
    for f in FRACS:
        blocks, leaks = [], []
        for _ in range(RUNS):
            is_att = rng.random(N_FLOWS) < f
            p = np.where(is_att, rng.choice(attack_p[c], N_FLOWS), rng.choice(benign_p, N_FLOWS))
            j = simulate(p)
            blocks.append(j is not None)
            leaks.append(is_att[: (j + 1 if j is not None else N_FLOWS)].sum())
        res.append({"attack type": c, "f": f, "P(blocked in 1000 flows)": np.mean(blocks),
                    "median attack flows leaked": float(np.median(leaks)),
                    "per-flow baseline leaks": float(round(f * N_FLOWS * (attack_p[c] < 0.5).mean(), 1))})
R = pd.DataFrame(res)

say("\nBenign-only entity (f=0): probability it is wrongly blocked within 1000 flows = "
    f"{R[(R.f == 0)]['P(blocked in 1000 flows)'].mean():.3f}")
say("\nP(entity blocked within 1000 flows)  -- rows: attack type, columns: attack fraction f")
say(R.pivot(index="attack type", columns="f", values="P(blocked in 1000 flows)").reindex(CLASSES).round(2).to_string())
say("\nMedian attack flows that got through before the block (entity trust)")
say(R.pivot(index="attack type", columns="f", values="median attack flows leaked").reindex(CLASSES).round(0).to_string())
say("\nAttack flows that get through with plain per-flow blocking (never blocks the source; leaks the missed fraction of every attack flow)")
say(R.pivot(index="attack type", columns="f", values="per-flow baseline leaks").reindex(CLASSES).round(0).to_string())

say("\nEvasion frontier f*: smallest attack fraction that is blocked with probability >= 0.9")
for c in CLASSES:
    ok = R[(R["attack type"] == c) & (R["P(blocked in 1000 flows)"] >= 0.9)]
    say(f"  {c:<11} f* = {ok.f.min():.2f}" if len(ok) else f"  {c:<11} never blocked (even at f=1.00)")
say("Assumptions: flows are drawn independently from the real test score distributions; real traffic has more structure.")

R.to_csv("results_part6_evasion.csv", index=False)
try:
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    for c in CLASSES:
        s = R[R["attack type"] == c]; ax.plot(s.f * 100, s["P(blocked in 1000 flows)"], "o-", label=c)
    ax.set_xscale("symlog", linthresh=1); ax.set_xlabel("attack flows as % of the entity's flows (f)")
    ax.set_ylabel("P(entity blocked within 1000 flows)"); ax.axhline(0.9, ls="--", c="grey", lw=1)
    ax.legend(fontsize=8); ax.set_title("Evasion frontier (entity trust)")
    Path("docs").mkdir(exist_ok=True); fig.savefig("docs/evasion_frontier.png", dpi=150, bbox_inches="tight")
    say("saved docs/evasion_frontier.png")
except Exception as e:
    say(f"(plot skipped: {e})")
say(f"Done in {time.time()-t0:.0f} s")
Path("results_part6_evasion.txt").write_text("\n".join(log), encoding="utf-8")