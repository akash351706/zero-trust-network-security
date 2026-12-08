from pathlib import Path
import numpy as np, pandas as pd

folder = Path("data/raw/cicids2017")
outdir = Path("data/processed"); outdir.mkdir(parents=True, exist_ok=True)
for f in sorted(folder.glob("*.csv")):
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    n0 = len(df)
    df = df.dropna(subset=["Flow ID", "Label"]).copy()
    ts = pd.to_datetime(df["Timestamp"], dayfirst=True)
    df["Timestamp"] = ts.where(ts.dt.hour >= 8, ts + pd.Timedelta(hours=12))
    df["Label"] = df["Label"].astype(str).str.strip().str.replace(r"[^\x20-\x7e]", "-", regex=True).str.replace(r"\s+-\s*|\s{2,}", " - ", regex=True)
    ports = ["Source Port", "Destination Port"]
    feat = [c for c in df.select_dtypes("number").columns if c not in ports]
    df[feat] = df[feat].replace([np.inf, -np.inf], np.nan).astype("float32")
    n1 = len(df)
    df = df.dropna(subset=feat)
    n2 = len(df)
    df = df.drop_duplicates(subset=["Flow ID", "Timestamp"] + feat)
    n3 = len(df)
    df[ports] = df[ports].astype("int32")
    for c in ["Flow ID", "Source IP", "Destination IP", "Label"]:
        df[c] = df[c].astype("category")
    df = df.sort_values("Timestamp", kind="stable").reset_index(drop=True)
    name = f.name.split(".")[0]
    df.to_pickle(outdir / f"{name}.pkl")
    print(f"{name}: raw {n0:,} | after empty-row drop {n1:,} | after inf/NaN drop {n2:,} | after dedup {n3:,}")
    print("   ", df["Label"].value_counts().to_dict(), "|", df["Timestamp"].min(), "->", df["Timestamp"].max())
    del df
print("\nSaved cleaned files to data/processed")
