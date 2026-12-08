import sys, zipfile
from pathlib import Path

zip_path = Path("data/raw/GeneratedLabelledFlows.zip")
out_dir = Path("data/raw/cicids2017")
out_dir.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(zip_path) as z:
    for info in z.infolist():
        if info.is_dir():
            continue
        name = Path(info.filename).name.strip()
        target = out_dir / name
        with z.open(info) as src, open(target, "wb") as dst:
            while chunk := src.read(1 << 20):
                dst.write(chunk)
        print(f"extracted {name}  ({target.stat().st_size:,} bytes)")
print("Done. Files:", len(list(out_dir.glob("*.csv"))))