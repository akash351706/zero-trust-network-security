from pathlib import Path
import numpy as np, pandas as pd

out = []
Path("data/splits").mkdir(parents=True, exist_ok=True)
for f in sorted(Path("data/processed").glob("*.pkl")):
    df = pd.read_pickle(f)
    df["Label"] = df["Label"].astype(str)
    split = pd.Series("", index=df.index, dtype=object)
    for label, g in df.groupby("Label"):
        n = len(g)
        gap = min(100, n // 50)
        a, b = int(n * 0.6), int(n * 0.8)
        s = np.array(["train"] * a + ["val"] * (b - a) + ["test"] * (n - b), dtype=object)
        for edge in (a, b):
            s[max(0, edge - gap):edge + gap] = "gap"
        split.loc[g.index] = s
    pd.DataFrame({"split": split}).to_pickle(Path("data/splits") / (f.stem + "_split.pkl"))
    out.append(pd.DataFrame({"Label": df["Label"], "split": split}))
d = pd.concat(out, ignore_index=True)
table = pd.crosstab(d["Label"], d["split"])[["train", "val", "test", "gap"]]
print(table)
print("\nflows in gap (dropped):", (d["split"] == "gap").sum())
Path("docs").mkdir(exist_ok=True)
Path("docs/split_summary.txt").write_text(table.to_string(), encoding="utf-8")