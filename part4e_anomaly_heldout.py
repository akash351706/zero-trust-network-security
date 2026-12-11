import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
warnings.filterwarnings("ignore")

SEED, TEST_FRAC = 42, 0.3
META = ["SrcIP", "DstIP", "SrcPort", "Time", "Label", "Orig", "Session", "y", "Destination Port"]
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))

tb = pd.read_csv("data_testbed/flows.csv.gz")
tb.columns = [str(c).strip() for c in tb.columns]
tb["y"] = (tb["Label"].astype(str).str.upper() != "BENIGN").astype(int)
feats = [c for c in tb.columns if c not in META]
X = tb[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype(float)

# same session split as part4d (same seed, same order)
sess = tb.groupby("Session")["Orig"].agg(lambda s: s.mode().iloc[0]).reset_index()
rng = np.random.default_rng(SEED)
test_sessions = set()
for g, d in sess.groupby("Orig"):
    names = rng.permutation(d["Session"].to_numpy())
    test_sessions |= set(names[: max(1, int(round(len(names) * TEST_FRAC)))])
is_test = tb["Session"].isin(test_sessions).to_numpy()

ben_train = np.flatnonzero((tb.y == 0).to_numpy() & ~is_test)
ben_fit = np.random.default_rng(1).permutation(ben_train)[:100000]
iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1).fit(X.iloc[ben_fit])
score = -iso.score_samples(X)                      # higher = more unusual
thr = np.quantile(score[ben_fit], 0.99)            # about 1% false alarms on normal training flows
tb["score"], tb["flag"] = score, score >= thr
say(f"IsolationForest trained on {len(ben_fit):,} normal flows only (never saw any attack). Threshold = 99th percentile of normal.")

ben_test = tb[(tb.y == 0) & is_test]
say(f"false-alarm rate on unseen normal flows: {ben_test.flag.mean():.4f}   ({len(ben_test):,} flows)")
atk = tb[tb.y == 1]
say("\nfraction of attack flows flagged, per generator (all sessions, the detector never saw any attack):")
t = atk.groupby("Orig")["flag"].agg(["mean", "size"]); t.columns = ["fraction flagged", "flows"]
say(t.round(4).to_string())
for g in sorted(atk.Orig.unique()):
    m = pd.concat([atk[atk.Orig == g], ben_test])
    say(f"AUROC {g} vs normal: {roc_auc_score(m.y, m.score):.4f}")
say(f"\nDone in {time.time()-t0:.0f} s")
Path("results_part4_anomaly.txt").write_text("\n".join(log), encoding="utf-8")