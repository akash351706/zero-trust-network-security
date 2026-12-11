import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score, f1_score
warnings.filterwarnings("ignore")

CAP, TREES, SEED, TEST_FRAC = 20000, 100, 42, 0.3
META = ["SrcIP", "DstIP", "SrcPort", "Time", "Label", "Orig", "Session", "y", "Destination Port"]
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))

tb = pd.read_csv("data_testbed/flows.csv.gz")
tb.columns = [str(c).strip() for c in tb.columns]
tb["y"] = (tb["Label"].astype(str).str.upper() != "BENIGN").astype(int)
feats = [c for c in tb.columns if c not in META]
X = tb[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype(float)
say(f"flows {len(tb):,}  features {len(feats)}  sessions {tb.Session.nunique()}")

# one generator per session; split SESSIONS (not flows) 70/30 inside each generator
sess = tb.groupby("Session")["Orig"].agg(lambda s: s.mode().iloc[0]).reset_index()
rng = np.random.default_rng(SEED)
test_sessions = set()
for g, d in sess.groupby("Orig"):
    names = rng.permutation(d["Session"].to_numpy())
    test_sessions |= set(names[: max(1, int(round(len(names) * TEST_FRAC)))])
is_test = tb["Session"].isin(test_sessions).to_numpy()
say(f"train sessions {sess.shape[0]-len(test_sessions)}, test sessions {len(test_sessions)}")
say("generators: " + ", ".join(f"{g}={n}" for g, n in sess.Orig.value_counts().items()))

def fit(train_mask):
    d = tb[train_mask]
    keep = np.concatenate([rng.permutation(ix)[:CAP] for _, ix in d.groupby(["Orig", "y"]).indices.items()])
    idx = d.index.to_numpy()[np.sort(keep)]
    return RandomForestClassifier(n_estimators=TREES, max_depth=20, random_state=SEED, n_jobs=-1).fit(X.loc[idx], tb.loc[idx, "y"])

def report(rf, mask, title):
    p = rf.predict_proba(X[mask])[:, 1]; d = tb[mask].assign(p=p, flag=p >= 0.5)
    say(f"\n{title}")
    say(f"AUROC {roc_auc_score(d.y, d.p):.4f}   F1 {f1_score(d.y, d.flag):.4f}   attack recall {d[d.y==1].flag.mean():.4f}   false-alarm rate {d[d.y==0].flag.mean():.4f}")
    t = d.groupby(["Orig", "y"])["flag"].agg(["mean", "size"]); t.columns = ["fraction flagged", "flows"]
    say("(y=0 rows: false alarms; y=1 rows: detection)\n" + t.round(4).to_string())

# A. seen generators, UNSEEN sessions
rfA = fit(~is_test)
report(rfA, is_test, "A. SEEN generators, UNSEEN sessions (honest in-domain test)")

# B. leave one generator out: the whole generator is unseen
for g in ["synflood", "httpflood", "slowloris", "ddos", "portscan"]:
    rfB = fit((~is_test) & (tb["Orig"] != g).to_numpy())
    report(rfB, (tb["Orig"] == g).to_numpy(), f"B. HELD-OUT generator: {g} (never seen in training)")

say(f"\nDone in {time.time()-t0:.0f} s")
Path("results_part4_testbed_model.txt").write_text("\n".join(log), encoding="utf-8")