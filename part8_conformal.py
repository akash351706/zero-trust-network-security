import time
from pathlib import Path
import numpy as np, pandas as pd

ALPHAS = [0.01, 0.05, 0.10]
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))

d = pd.read_pickle("data/scores/scores_valtest.pkl").sort_values("Time", kind="stable").reset_index(drop=True)
d["attack"] = (d["y"] != "Benign").astype(int)
d["s_att"] = 1 - d["p_raw"]
d["s_ben"] = d["p_raw"]
GROUP = {"DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "DDoS": "DDoS", "PortScan": "PortScan", "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack", "Web Attack - Sql Injection": "WebAttack",
         "Bot": "Other", "Infiltration": "Other", "BENIGN": "Benign"}
d["grp"] = d["Orig"].map(GROUP)

val = d[d.split == "val"].copy(); test = d[d.split == "test"].copy()
val["rank"] = val.groupby("Orig").cumcount() / val.groupby("Orig")["Orig"].transform("size")
cal, val_eval = val[val["rank"] < 0.5], val[val["rank"] >= 0.5]

def qhat(scores, alpha):
    n = len(scores); k = int(np.ceil((n + 1) * (1 - alpha)))
    return np.inf if k > n else np.sort(scores)[k - 1]

def sets(df, q_ben, q_att):
    in_ben = (df["s_ben"].to_numpy() <= q_ben); in_att = (df["s_att"].to_numpy() <= q_att)
    return in_ben, in_att

def report(name, df, q_ben, q_att, alpha):
    ib, ia = sets(df, q_ben, q_att)
    y = df["attack"].to_numpy(); covered = np.where(y == 1, ia, ib)
    size = ib.astype(int) + ia.astype(int)
    return {"period": name, "alpha": alpha, "coverage": covered.mean(),
            "cov benign": covered[y == 0].mean(), "cov attack": covered[y == 1].mean(),
            "singleton": (size == 1).mean(), "both (ambiguous)": (size == 2).mean(), "empty": (size == 0).mean()}

rows = []
for alpha in ALPHAS:
    q_ben = qhat(cal.loc[cal.attack == 0, "s_ben"].to_numpy(), alpha)
    q_att = qhat(cal.loc[cal.attack == 1, "s_att"].to_numpy(), alpha)
    rows += [report("val, same period (2nd half)", val_eval, q_ben, q_att, alpha),
             report("TEST, later period", test, q_ben, q_att, alpha)]
R = pd.DataFrame(rows)
say("Measured coverage of conformal prediction sets (target = 1 - alpha)")
say(R.to_string(index=False, float_format=lambda x: f"{x:.4f}"))

alpha = 0.05
q_ben = qhat(cal.loc[cal.attack == 0, "s_ben"].to_numpy(), alpha); q_att = qhat(cal.loc[cal.attack == 1, "s_att"].to_numpy(), alpha)
ib, ia = sets(test, q_ben, q_att)
test["covered"] = np.where(test["attack"] == 1, ia, ib)
test["ambiguous"] = ib & ia
say("\nTEST coverage per traffic type at alpha = 0.05 (target 0.95); a low value means the model is trusted on traffic it does not know")
tab = test.groupby("grp").agg(flows=("covered", "size"), coverage=("covered", "mean"), ambiguous=("ambiguous", "mean")).reindex(
    ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Other"])
say(tab.to_string(float_format=lambda x: f"{x:.4f}"))
say(f"\nDone in {time.time() - t0:.0f} s")
R.to_csv("results_part8_conformal.csv", index=False)
Path("results_part8_conformal.txt").write_text("\n".join(log), encoding="utf-8")