import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import roc_auc_score
warnings.filterwarnings("ignore")

CAP, SEED, TEST_FRAC = 20000, 42, 0.3
META = ["SrcIP", "DstIP", "SrcPort", "Time", "Label", "Orig", "Session", "y", "Destination Port"]
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))

tb = pd.read_csv("data_testbed/flows.csv.gz")
tb.columns = [str(c).strip() for c in tb.columns]
tb["y"] = (tb["Label"].astype(str).str.upper() != "BENIGN").astype(int)
feats = [c for c in tb.columns if c not in META]
X = tb[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype(float)

sess = tb.groupby("Session")["Orig"].agg(lambda s: s.mode().iloc[0]).reset_index()
rng = np.random.default_rng(SEED)
test_sessions = set()
for g, d in sess.groupby("Orig"):
    names = rng.permutation(d["Session"].to_numpy())
    test_sessions |= set(names[: max(1, int(round(len(names) * TEST_FRAC)))])
is_test = tb["Session"].isin(test_sessions).to_numpy()

# anomaly branch: trained on normal training flows only
ben_train = np.flatnonzero((tb.y == 0).to_numpy() & ~is_test)
ben_fit = np.random.default_rng(1).permutation(ben_train)[:100000]
iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1).fit(X.iloc[ben_fit])
score = -iso.score_samples(X); thr = np.quantile(score[ben_fit], 0.99)
tb["f_iso"] = score >= thr

def fit_rf(mask):
    d = tb[mask]
    keep = np.concatenate([rng.permutation(ix)[:CAP] for _, ix in d.groupby(["Orig", "y"]).indices.items()])
    idx = d.index.to_numpy()[np.sort(keep)]
    return RandomForestClassifier(n_estimators=100, max_depth=20, random_state=SEED, n_jobs=-1).fit(X.loc[idx], tb.loc[idx, "y"])

ben_test = (tb.y == 0).to_numpy() & is_test
rows = []
for g in ["synflood", "httpflood", "ddos", "slowloris", "portscan"]:
    rf = fit_rf((~is_test) & (tb["Orig"] != g).to_numpy())     # supervised branch never saw generator g
    atk = ((tb["Orig"] == g) & (tb.y == 1)).to_numpy()
    f_rf_atk = rf.predict_proba(X[atk])[:, 1] >= 0.5
    f_rf_ben = rf.predict_proba(X[ben_test])[:, 1] >= 0.5
    f_iso_atk = tb.loc[atk, "f_iso"].to_numpy(); f_iso_ben = tb.loc[ben_test, "f_iso"].to_numpy()
    rows.append({"hidden attack": g, "flows": int(atk.sum()),
                 "supervised only": f_rf_atk.mean(), "anomaly only": f_iso_atk.mean(),
                 "COMBINED (either)": (f_rf_atk | f_iso_atk).mean(),
                 "false alarm: supervised": f_rf_ben.mean(), "false alarm: COMBINED": (f_rf_ben | f_iso_ben).mean()})
    say(f"done {g} ({time.time()-t0:.0f} s)")
res = pd.DataFrame(rows).set_index("hidden attack")
say("\nDETECTION of an attack type neither branch was trained on (supervised branch never saw it; anomaly branch never sees any attack)")
say(res.round(4).to_string())
say(f"\nunseen normal flows used for false-alarm rate: {int(ben_test.sum()):,}")
say(f"Done in {time.time()-t0:.0f} s")
res.to_csv("results_part4_combined.csv")
Path("results_part4_combined.txt").write_text("\n".join(log), encoding="utf-8")