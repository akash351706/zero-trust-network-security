"""CSE-CIC-IDS2018 check, as fixed in cicids2018_plan.md before the data was opened.
Usage: python cicids2018_run.py <folder with day15.csv and day21.csv> [folder with CICIDS2017 processed + split pickles]
Writes results_part38_cicids2018.txt (tests A1 and B) and, when the second folder is given, results_part39_cicids2017_to_2018.txt (A2)."""
import sys, time, warnings
from pathlib import Path
import numpy as np, pandas as pd, joblib, sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import roc_auc_score, brier_score_loss
warnings.filterwarnings("ignore")

NAMES = {  # CICIDS2018 column -> testbed / CICIDS2017 name
 'Dst Port':'Destination Port','Protocol':'Protocol','Flow Duration':'Flow Duration','Tot Fwd Pkts':'Total Fwd Packets',
 'Tot Bwd Pkts':'Total Backward Packets','TotLen Fwd Pkts':'Total Length of Fwd Packets','TotLen Bwd Pkts':'Total Length of Bwd Packets',
 'Fwd Pkt Len Max':'Fwd Packet Length Max','Fwd Pkt Len Min':'Fwd Packet Length Min','Fwd Pkt Len Mean':'Fwd Packet Length Mean',
 'Fwd Pkt Len Std':'Fwd Packet Length Std','Bwd Pkt Len Max':'Bwd Packet Length Max','Bwd Pkt Len Min':'Bwd Packet Length Min',
 'Bwd Pkt Len Mean':'Bwd Packet Length Mean','Bwd Pkt Len Std':'Bwd Packet Length Std','Flow Byts/s':'Flow Bytes/s',
 'Flow Pkts/s':'Flow Packets/s','Flow IAT Mean':'Flow IAT Mean','Flow IAT Std':'Flow IAT Std','Flow IAT Max':'Flow IAT Max',
 'Flow IAT Min':'Flow IAT Min','Fwd IAT Tot':'Fwd IAT Total','Fwd IAT Mean':'Fwd IAT Mean','Fwd IAT Std':'Fwd IAT Std',
 'Fwd IAT Max':'Fwd IAT Max','Fwd IAT Min':'Fwd IAT Min','Bwd IAT Tot':'Bwd IAT Total','Bwd IAT Mean':'Bwd IAT Mean',
 'Bwd IAT Std':'Bwd IAT Std','Bwd IAT Max':'Bwd IAT Max','Bwd IAT Min':'Bwd IAT Min','Fwd PSH Flags':'Fwd PSH Flags',
 'Bwd PSH Flags':'Bwd PSH Flags','Fwd URG Flags':'Fwd URG Flags','Bwd URG Flags':'Bwd URG Flags','Fwd Header Len':'Fwd Header Length',
 'Bwd Header Len':'Bwd Header Length','Fwd Pkts/s':'Fwd Packets/s','Bwd Pkts/s':'Bwd Packets/s','Pkt Len Min':'Min Packet Length',
 'Pkt Len Max':'Max Packet Length','Pkt Len Mean':'Packet Length Mean','Pkt Len Std':'Packet Length Std',
 'Pkt Len Var':'Packet Length Variance','FIN Flag Cnt':'FIN Flag Count','SYN Flag Cnt':'SYN Flag Count','RST Flag Cnt':'RST Flag Count',
 'PSH Flag Cnt':'PSH Flag Count','ACK Flag Cnt':'ACK Flag Count','URG Flag Cnt':'URG Flag Count','CWE Flag Count':'CWE Flag Count',
 'ECE Flag Cnt':'ECE Flag Count','Down/Up Ratio':'Down/Up Ratio','Pkt Size Avg':'Average Packet Size',
 'Fwd Seg Size Avg':'Avg Fwd Segment Size','Bwd Seg Size Avg':'Avg Bwd Segment Size','Fwd Byts/b Avg':'Fwd Avg Bytes/Bulk',
 'Fwd Pkts/b Avg':'Fwd Avg Packets/Bulk','Fwd Blk Rate Avg':'Fwd Avg Bulk Rate','Bwd Byts/b Avg':'Bwd Avg Bytes/Bulk',
 'Bwd Pkts/b Avg':'Bwd Avg Packets/Bulk','Bwd Blk Rate Avg':'Bwd Avg Bulk Rate','Subflow Fwd Pkts':'Subflow Fwd Packets',
 'Subflow Fwd Byts':'Subflow Fwd Bytes','Subflow Bwd Pkts':'Subflow Bwd Packets','Subflow Bwd Byts':'Subflow Bwd Bytes',
 'Init Fwd Win Byts':'Init_Win_bytes_forward','Init Bwd Win Byts':'Init_Win_bytes_backward','Fwd Act Data Pkts':'act_data_pkt_fwd',
 'Fwd Seg Size Min':'min_seg_size_forward','Active Mean':'Active Mean','Active Std':'Active Std','Active Max':'Active Max',
 'Active Min':'Active Min','Idle Mean':'Idle Mean','Idle Std':'Idle Std','Idle Max':'Idle Max','Idle Min':'Idle Min'}
CAP, t0 = 40000, time.time()
data_dir = Path(sys.argv[1])
bundle = joblib.load("live_model.joblib")
FEATS = bundle["features"]

def make_writer(path):
    log = []
    def say(s=""):
        print(s, flush=True); log.append(str(s)); Path(path).write_text("\n".join(log) + "\n", encoding="utf-8")
    return say

def load(name, say):
    d = pd.read_csv(data_dir / f"{name}.csv", low_memory=False)
    n0 = len(d)
    d = d[d["Label"] != "Label"]
    d = d.rename(columns=NAMES)
    if "Fwd Header Length" in d: d["Fwd Header Length.1"] = d["Fwd Header Length"]
    missing = [f for f in FEATS if f not in d.columns]
    for f in missing: d[f] = 0
    X = d[FEATS].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).astype("float32")
    ok = np.array(X.notna().all(axis=1))
    ts = pd.to_datetime(d["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
    ts = ts.where(ts.dt.hour >= 8, ts + pd.Timedelta(hours=12))   # 12-hour clock, as in part2_clean.py
    ok &= ts.notna().to_numpy()
    X, lab, ts = X[ok], d["Label"][ok].astype(str), ts[ok]
    X = X.assign(Label=lab.to_numpy(), Time=ts.to_numpy(), Day=name)
    say(f"{name}: rows {n0:,} | used {len(X):,} | dropped {n0-len(X):,} | unmatched features {missing or 'none'} | "
        f"rows repeating another row's 79 features and label: {X.duplicated(FEATS + ['Label']).mean():.1%}")
    say("    " + str(X["Label"].value_counts().to_dict()))
    return X

say = make_writer("results_part38_cicids2018.txt")
say(f"CSE-CIC-IDS2018, two days (plan: cicids2018_plan.md). scikit-learn {sklearn.__version__}")
data = pd.concat([load(n, say) for n in ("day15", "day21")], ignore_index=True)
attack = (data["Label"] != "Benign").to_numpy()
X = data[FEATS]
KINDS = [k for k in data["Label"].unique() if k != "Benign"]

def table(say, p, y, lab, thr):
    f = p >= thr
    out = f"    flag at >= {thr}: benign {f[~y].mean():.4%} ({int(f[~y].sum()):,}/{int((~y).sum()):,}) | attack {f[y].mean():.4%} | "
    say(out + " ; ".join(f"{k} {f[lab == k].mean():.2%}" for k in KINDS))

def transfer(say, title, rf, iso):
    raw = rf.predict_proba(X)[:, 1]; cal = iso.predict(raw)
    auc_c, auc_r = roc_auc_score(attack, cal), roc_auc_score(attack, raw)
    say(f"\n{title}\n  AUROC calibrated {auc_c:.4f} (raw {auc_r:.4f}) | Brier calibrated {brier_score_loss(attack, cal):.4f} | flows {len(cal):,}")
    for thr in (0.5, 0.9): table(say, cal, attack, data["Label"].to_numpy(), thr)
    fa = (cal >= 0.5)[~attack].mean()
    say(f"  pass target (AUROC >= 0.90 and benign flagged <= 1% at 0.5): {'MET' if auc_c >= 0.90 and fa <= 0.01 else 'NOT MET'}")

transfer(say, "A1. Testbed model (live_model.joblib, unchanged) on all CSE-CIC-IDS2018 flows", bundle["model"], bundle["calibrator"])

# ---------- B ----------
split = np.full(len(data), "gap", dtype=object)
for _, g in data.groupby(["Day", "Label"], sort=False):
    idx = g.sort_values("Time", kind="stable").index.to_numpy(); n = len(idx)
    gap = min(100, n // 50); a, b = int(n * 0.6), int(n * 0.8)
    s = np.array(["train"] * a + ["cal"] * (b - a) + ["test"] * (n - b), dtype=object)
    for edge in (a, b): s[max(0, edge - gap):edge + gap] = "gap"
    split[idx] = s
rng = np.random.default_rng(42)
lab = data["Label"].to_numpy()
tr = np.sort(np.concatenate([rng.permutation(np.flatnonzero((split == "train") & (lab == c)))[:CAP] for c in ["Benign"] + KINDS]))
ca, te = np.flatnonzero(split == "cal"), np.flatnonzero(split == "test")
Xtr = X.iloc[tr]
rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3, class_weight="balanced", random_state=42, n_jobs=-1).fit(Xtr, attack[tr].astype(int))
iforest = IsolationForest(n_estimators=100, random_state=42, n_jobs=-1).fit(Xtr[~attack[tr]])
iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(rf.predict_proba(X.iloc[ca])[:, 1], attack[ca].astype(int))
Xte, yte, lte = X.iloc[te], attack[te], lab[te]
raw = rf.predict_proba(Xte)[:, 1]
scores = {"RAW": raw, "CAL": iso.predict(raw),
          "B3": 0.55 * raw + 0.40 / (1.0 + np.exp(iforest.score_samples(Xte)))}   # sigmoid(-score_samples)
say(f"\nB. Trained and tested inside CSE-CIC-IDS2018, time-ordered split: train {len(tr):,} (capped) | calibration {len(ca):,} | test {len(te):,}")
for name, p in scores.items():
    say(f"  {name}: AUROC {roc_auc_score(yte, p):.5f} | Brier {brier_score_loss(yte, p):.6f} | highest score on benign {p[~yte].max():.4f}, on attack {p[yte].max():.4f}")
    for thr in (0.5, 0.9): table(say, p, yte, lte, thr)

def compare(a, b):
    """Benign flag share of a minus b, with a paired bootstrap 95% interval over benign flows."""
    fa, fb = (scores[a] >= 0.5)[~yte], (scores[b] >= 0.5)[~yte]
    n = len(fa); only_a, only_b = int((fa & ~fb).sum()), int((~fa & fb).sum())
    draws = np.random.default_rng(42).multinomial(n, [only_a / n, only_b / n, 1 - (only_a + only_b) / n], size=10000)
    lo, hi = np.percentile((draws[:, 0] - draws[:, 1]) / n, [2.5, 97.5])
    det = (scores[a] >= 0.5)[yte].mean() - (scores[b] >= 0.5)[yte].mean()
    say(f"  {a} minus {b}: benign flagged {(only_a - only_b) / n:+.5%} [95% {lo:+.5%}, {hi:+.5%}] (only {a}: {only_a}, only {b}: {only_b}) | attack detected {det:+.4%}")
    return (only_a - only_b) / n, lo, hi, det

say("\nComparisons at >= 0.5")
d, lo, hi, det = compare("CAL", "B3")
compare("CAL", "RAW")
h1 = d < 0 and hi < 0 and det >= -0.01
say(f"H1 (CAL flags less benign than B3, interval excludes 0, detects at most 1 point less): {'PASSED' if h1 else 'NOT PASSED'}")
say("\nLimits: no source address in these files, so trust memory, gate and blocking are not tested; no port scan flows; flows of one "
    "session are not independent, so intervals are optimistic; both published files hold exactly 1,048,575 rows (the spreadsheet row limit); "
    "the dataset has reported labelling and flow errors; repeated rows were kept, so near-identical flows can sit in both train and test.")
say(f"Done in {time.time()-t0:.0f} s")

# ---------- A2 ----------
if len(sys.argv) > 2:
    say2 = make_writer("results_part39_cicids2017_to_2018.txt")
    say2(f"A2. Model trained only on the CICIDS2017 training split, tested on all CSE-CIC-IDS2018 flows used above. scikit-learn {sklearn.__version__}")
    root = Path(sys.argv[2]); parts = []
    for f in sorted((root / "processed").glob("*.pkl")):
        df = pd.read_pickle(f)
        df["split"] = pd.read_pickle(root / "splits" / (f.stem + "_split.pkl"))["split"].values
        df = df[df["split"].isin(["train", "val"])]
        parts.append(df[FEATS + ["Label", "split"]])
    c = pd.concat(parts, ignore_index=True); del parts
    cl = c["Label"].astype(str).to_numpy(); yc = (cl != "BENIGN").astype(int)
    is_tr = (c["split"] == "train").to_numpy()
    rng = np.random.default_rng(42)
    keep = np.sort(np.concatenate([rng.permutation(np.flatnonzero(is_tr & (cl == k)))[:CAP] for k in sorted(set(cl))]))
    Xc = c[FEATS].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    va = np.flatnonzero(~is_tr)
    rf17 = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3, class_weight="balanced", random_state=42, n_jobs=-1).fit(Xc.iloc[keep], yc[keep])
    iso17 = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(rf17.predict_proba(Xc.iloc[va])[:, 1], yc[va])
    say2(f"CICIDS2017: train {len(keep):,} (capped) | calibration {len(va):,}")
    transfer(say2, "Results on CSE-CIC-IDS2018", rf17, iso17)
    say2(f"Done in {time.time()-t0:.0f} s")
