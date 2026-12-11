import warnings
from pathlib import Path
import numpy as np, pandas as pd
from scipy.stats import ks_2samp
warnings.filterwarnings("ignore")

GROUP = {"BENIGN": "Benign"}
DROP = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp"]
tb = pd.read_csv("data_testbed/flows.csv.gz")
tb.columns = [str(c).strip() for c in tb.columns]
tb = tb[(tb[[c for c in ["y","Class","class","Label","label"] if c in tb.columns][0]].astype(str).isin(["Benign","BENIGN"])) & (tb["Protocol"] == 6) & (tb["Destination Port"] == 80)]

parts = []
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    df["split"] = pd.read_pickle(Path("data/splits") / (f.stem + "_split.pkl"))["split"].values
    df = df[(df["split"] == "train") & (df["Label"].astype(str) == "BENIGN")].copy()
    df = df.drop(columns=[c for c in DROP + ["Label"] if c in df.columns])
    df.columns = [str(c).strip() for c in df.columns]
    df = df[(df["Protocol"] == 6) & (df["Destination Port"] == 80)]
    parts.append(df)
cic = pd.concat(parts, ignore_index=True)
print(f"matched benign TCP port 80 flows: CICIDS {len(cic):,}  testbed {len(tb):,}")

skip = {"split", "Protocol", "Destination Port"}
feats = [c for c in cic.columns if c in tb.columns and c not in skip]
def clean(d): return d[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype(float)
a = clean(cic.sample(min(20000, len(cic)), random_state=1))
b = clean(tb.sample(min(20000, len(tb)), random_state=1))
ks = pd.DataFrame({"feature": feats, "KS": [ks_2samp(a[c], b[c]).statistic for c in feats]}).sort_values("KS", ascending=False)
ks.to_csv("results_part4_matched_parity.csv", index=False)
out = (f"MATCHED PARITY (benign, TCP port 80 only)\nfeatures with KS > 0.5: {(ks.KS > 0.5).sum()} of {len(ks)};  "
       f"KS > 0.3: {(ks.KS > 0.3).sum()};  median KS {ks.KS.median():.3f}\nmost different 12:\n"
       + ks.head(12).round(3).to_string(index=False))
print(out)
Path("results_part4_matched_parity.txt").write_text(out, encoding="utf-8")
