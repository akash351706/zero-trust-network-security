from pathlib import Path
import pandas as pd

folder = Path("data/raw/cicids2017")
total = pd.Series(dtype="int64")
lines = []
for f in sorted(folder.glob("*.csv")):
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    ts = pd.to_datetime(df["Timestamp"], errors="coerce", dayfirst=True)
    lab = df["Label"].astype(str).str.strip()
    missing_label = df["Label"].isna().sum()
    total = total.add(df["Label"].dropna().astype(str).str.strip().value_counts(), fill_value=0)
    lines.append(f"\n== {f.name}")
    lines.append(f"rows={len(df):,} columns={df.shape[1]} bad_timestamps={ts.isna().sum():,} missing_labels={missing_label:,}")
    lines.append(f"time range: {ts.min()}  ->  {ts.max()}")
    lines.append(df["Label"].dropna().astype(str).str.strip().value_counts().to_string())
lines.append("\n== ALL FILES: label totals")
lines.append(total.astype(int).sort_values(ascending=False).to_string())
text = "\n".join(lines)
print(text)
Path("docs").mkdir(exist_ok=True)
Path("docs/cicids_profile.txt").write_text(text, encoding="utf-8")