import time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, brier_score_loss, f1_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
warnings.filterwarnings("ignore")

GROUP = {"BENIGN": "Benign", "DDoS": "DDoS", "PortScan": "PortScan",
         "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS",
         "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
         "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
         "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
         "Web Attack - Sql Injection": "WebAttack", "Bot": "Other", "Infiltration": "Other"}
CLASSES = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Other"]
DROP = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp", "Label"]
CAP, TREES, K = 40000, 100, 5
t0 = time.time()
log = []
def say(s=""):
    print(s); log.append(str(s))

parts = []
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    df["split"] = pd.read_pickle(Path("data/splits") / (f.stem + "_split.pkl"))["split"].values
    df = df[df["split"].isin(["train", "val", "test"])].copy()
    df["y"] = df["Label"].astype(str).map(GROUP)
    df["SrcIP"] = df["Source IP"].astype(str)
    df["Time"] = df["Timestamp"]
    df["Orig"] = df["Label"].astype(str)
    df["grp"] = f.stem + "|" + df["y"]
    df = df.drop(columns=[c for c in DROP if c in df.columns])
    parts.append(df)
data = pd.concat(parts, ignore_index=True); del parts
meta_cols = ["split", "y", "SrcIP", "Time", "Orig", "grp"]
feats = [c for c in data.columns if c not in meta_cols]
say(f"rows {len(data):,}  features {len(feats)}")

tr = data[data.split == "train"]
rng = np.random.default_rng(42)
keep = np.concatenate([rng.permutation(np.flatnonzero((tr["y"] == c).to_numpy()))[:CAP] for c in CLASSES])
tr = tr.iloc[np.sort(keep)].reset_index(drop=True)
tr = tr.sort_values("Time", kind="stable").reset_index(drop=True)
tr["fold"] = (tr.groupby("grp").cumcount() * K // tr.groupby("grp")["grp"].transform("size")).clip(0, K - 1)
Xtr, ytr = tr[feats].to_numpy(), tr["y"].to_numpy()

def base(Xa, ya, Xb, seed=42):
    rf = RandomForestClassifier(n_estimators=TREES, max_depth=20, random_state=seed, n_jobs=-1).fit(Xa, ya)
    p = rf.predict_proba(Xb)[:, [list(rf.classes_).index(c) for c in CLASSES]]
    iso = IsolationForest(n_estimators=100, random_state=seed, n_jobs=-1).fit(Xa[ya == "Benign"])
    return np.column_stack([p, -iso.score_samples(Xb)])

oof = np.zeros((len(tr), len(CLASSES) + 1))
for k in range(K):
    m = (tr["fold"] == k).to_numpy()
    oof[m] = base(Xtr[~m], ytr[~m], Xtr[m])
    say(f"out-of-fold {k+1}/{K} done ({time.time()-t0:.0f} s)")
meta = make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000)).fit(oof, ytr)

Xv = data[data.split == "val"]; Xt = data[data.split == "test"]
def stack_scores(d):
    f = base(Xtr, ytr, d[feats].to_numpy())
    P = meta.predict_proba(f)
    return 1.0 - P[:, list(meta.classes_).index("Benign")], P, f
pv, Pv, fv = stack_scores(Xv)
pt, Pt, ft = stack_scores(Xt)
yv = (Xv["y"] != "Benign").to_numpy().astype(int); yt = (Xt["y"] != "Benign").to_numpy().astype(int)

iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(pv, yv)
platt = LogisticRegression(C=1e6, max_iter=1000).fit(np.log((pv + 1e-6) / (1 - pv + 1e-6)).reshape(-1, 1), yv)
def platt_p(p): return platt.predict_proba(np.log((p + 1e-6) / (1 - p + 1e-6)).reshape(-1, 1))[:, 1]

def ece(p, y, bins=15):
    edges = np.linspace(0, 1, bins + 1); idx = np.clip(np.digitize(p, edges) - 1, 0, bins - 1); e = 0
    for b in range(bins):
        m = idx == b
        if m.any(): e += m.mean() * abs(p[m].mean() - y[m].mean())
    return e

say("\nAttack-vs-benign probability quality (p = P(attack); trust T = 1 - p)")
say(f"{'method':<22}{'ECE val':>9}{'ECE test':>10}{'Brier test':>12}{'AUROC test':>12}")
iso_rf = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(1 - fv[:, 0], yv)
variants = {"RF alone (raw)": (1 - fv[:, 0], 1 - ft[:, 0]), "RF alone + isotonic": (iso_rf.predict(1 - fv[:, 0]), iso_rf.predict(1 - ft[:, 0])),
            "raw meta-learner": (pv, pt), "Platt (fit on val)": (platt_p(pv), platt_p(pt)),
            "isotonic (fit on val)": (iso.predict(pv), iso.predict(pt))}
for name, (a, b) in variants.items():
    say(f"{name:<22}{ece(a, yv):>9.4f}{ece(b, yt):>10.4f}{brier_score_loss(yt, b):>12.4f}{roc_auc_score(yt, b):>12.4f}")
say("(ECE on val is optimistic for the calibrated rows because they were fitted on val; test is the honest number.)")

pc = iso.predict(pt); flagged = pc >= 0.5
say("\nDetection at calibrated p >= 0.5 on test (what fraction of each true class is flagged as attack):")
tab = pd.DataFrame({"flagged": flagged, "y": Xt["y"].to_numpy()}).groupby("y")["flagged"].agg(["mean", "size"]).reindex(CLASSES)
tab.columns = ["fraction flagged", "flows"]
say(tab.round(4).to_string())
say("(Benign row = false-alarm rate. 'Other' = Bot+Infiltration: later flows look unlike the training ones.)")
say(f"Binary attack-vs-benign F1 on test: {f1_score(yt, flagged.astype(int)):.4f}")

Path("data/scores").mkdir(parents=True, exist_ok=True)
rows = []
for d, p_raw, name in [(Xv, pv, "val"), (Xt, pt, "test")]:
    rows.append(pd.DataFrame({"split": name, "Time": d["Time"].to_numpy(), "SrcIP": d["SrcIP"].to_numpy(),
                              "y": d["y"].to_numpy(), "Orig": d["Orig"].to_numpy(),
                              "p_raw": p_raw, "p_cal": iso.predict(p_raw)}))
pd.concat(rows, ignore_index=True).to_pickle("data/scores/scores_valtest.pkl")
say("\nsaved data/scores/scores_valtest.pkl")

try:
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(5, 5)); ax.plot([0, 1], [0, 1], "k--", lw=1)
    for name, (a, b) in variants.items():
        bins = np.linspace(0, 1, 11); idx = np.clip(np.digitize(b, bins) - 1, 0, 9)
        xs = [b[idx == i].mean() for i in range(10) if (idx == i).sum() > 50]
        ys = [yt[idx == i].mean() for i in range(10) if (idx == i).sum() > 50]
        ax.plot(xs, ys, "o-", label=name)
    ax.set_xlabel("predicted P(attack)"); ax.set_ylabel("observed attack fraction (test)"); ax.legend(); ax.set_title("Reliability on later (test) data")
    Path("docs").mkdir(exist_ok=True); fig.savefig("docs/reliability_test.png", dpi=150, bbox_inches="tight")
    say("saved docs/reliability_test.png")
except Exception as e:
    say(f"(plot skipped: {e})")
say(f"\nDone in {time.time()-t0:.0f} s")
Path("results_part4_trust.txt").write_text("\n".join(log), encoding="utf-8")