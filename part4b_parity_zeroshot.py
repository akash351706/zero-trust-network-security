import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from scipy.stats import ks_2samp
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import roc_auc_score
warnings.filterwarnings("ignore")

GROUP = {"BENIGN": "Benign", "DDoS": "DDoS", "PortScan": "PortScan",
         "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS",
         "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
         "Web Attack - Sql Injection": "WebAttack", "Bot": "Other", "Infiltration": "Other"}
DROP = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp", "Label"]
CAP = 40000
t0 = time.time(); log = []
def say(s=""):
    print(s); log.append(str(s))
def finish():
    Path("results_part4_parity_zeroshot.txt").write_text("\n".join(log), encoding="utf-8")

tb = pd.read_csv("data_testbed/flows.csv.gz")
tb.columns = [str(c).strip() for c in tb.columns]
say(f"testbed flows {len(tb):,}, columns {len(tb.columns)}")
say("testbed columns: " + ", ".join(tb.columns))
lab = next((c for c in ["y", "Class", "class", "Label", "label"] if c in tb.columns), None)
if lab is None:
    say("STOP: no label column found. Send me the line above that starts with 'testbed columns'.")
    finish(); raise SystemExit
tb["y"] = tb[lab].astype(str).map(lambda v: GROUP.get(v, v))
if "Orig" not in tb.columns:
    tb["Orig"] = tb[lab].astype(str)
say("testbed classes: " + str(tb["y"].value_counts().to_dict()))

parts = []
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    df["split"] = pd.read_pickle(Path("data/splits") / (f.stem + "_split.pkl"))["split"].values
    df = df[df["split"].isin(["train", "val"])].copy()
    df["y"] = df["Label"].astype(str).map(GROUP)
    df = df.drop(columns=[c for c in DROP if c in df.columns])
    df.columns = [str(c).strip() for c in df.columns]
    parts.append(df)
cic = pd.concat(parts, ignore_index=True); del parts
feats = [c for c in cic.columns if c not in ("split", "y")]
common = [c for c in feats if c in tb.columns]
say(f"\nCICIDS features {len(feats)}, found in testbed {len(common)}")
say("missing in testbed: " + (", ".join(c for c in feats if c not in common) or "none"))

def clean(d):
    return d[common].replace([np.inf, -np.inf], np.nan).fillna(0).astype(float)

# ---- 1. feature parity (benign vs benign) ----
cb = cic[(cic.split == "train") & (cic.y == "Benign")]
tbb = tb[tb.y == "Benign"]
cb = clean(cb.sample(min(20000, len(cb)), random_state=1))
tbs = clean(tbb.sample(min(20000, len(tbb)), random_state=1))
ks = pd.DataFrame({"feature": common, "KS": [ks_2samp(cb[c], tbs[c]).statistic for c in common]}).sort_values("KS", ascending=False)
ks.to_csv("results_part4_parity.csv", index=False)
say("\nFEATURE PARITY (benign CICIDS vs benign testbed; KS 0 = same, 1 = totally different)")
say(f"features with KS > 0.5: {(ks.KS > 0.5).sum()} of {len(ks)};  KS > 0.3: {(ks.KS > 0.3).sum()};  median KS {ks.KS.median():.3f}")
say("most different 12:\n" + ks.head(12).round(3).to_string(index=False))

# ---- 2. zero-shot: CICIDS-trained model on testbed ----
tr = cic[cic.split == "train"].dropna(subset=["y"])
rng = np.random.default_rng(42)
keep = np.concatenate([rng.permutation(np.flatnonzero((tr.y == c).to_numpy()))[:CAP] for c in tr.y.unique()])
tr = tr.iloc[np.sort(keep)]
rf = RandomForestClassifier(n_estimators=100, max_depth=20, random_state=42, n_jobs=-1).fit(clean(tr), tr.y.to_numpy())
ib = list(rf.classes_).index("Benign")
va = cic[cic.split == "val"].dropna(subset=["y"])
va = va.sample(min(200000, len(va)), random_state=1)
pv = 1 - rf.predict_proba(clean(va))[:, ib]
iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(pv, (va.y != "Benign").astype(int))
pt = iso.predict(1 - rf.predict_proba(clean(tb))[:, ib])
tb["p_cal"] = pt; tb["flag"] = pt >= 0.5
yb = (tb.y != "Benign").astype(int)
say(f"\nZERO-SHOT (model trained only on CICIDS, features used: {len(common)}, no testbed data)")
say(f"AUROC attack-vs-benign on testbed: {roc_auc_score(yb, pt):.4f}")
tab = tb.groupby(["y", "Orig"])["flag"].agg(["mean", "size"])
tab.columns = ["fraction flagged", "flows"]
say("(for y = Benign the fraction flagged is the false-alarm rate)\n" + tab.round(4).to_string())
tb[["y", "Orig", "p_cal", "flag"]].to_csv("results_part4_zeroshot_flows.csv", index=False)
say(f"\nDone in {time.time()-t0:.0f} s")
finish()