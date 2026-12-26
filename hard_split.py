"""Task 3: set aside the first admin and noisy recordings (see task3_collection_notes.md).
Lines are moved as text, so no value changes. The full original is kept as hard_flows.csv.before_split."""
import os, sys

SRC, OUT = "hard_flows.csv", "hard_flows_rejected_v1.csv"
if os.path.exists(OUT):
    sys.exit("already split (" + OUT + " exists). Nothing changed.")
lines = open(SRC, newline="").read().splitlines(True)
head, rows = lines[0], lines[1:]
bad = [r for r in rows if "Benign-admin-" in r or "Benign-noisy-" in r]
good = [r for r in rows if r not in set(bad)]
open(OUT, "w", newline="").write(head + "".join(bad))
os.replace(SRC, SRC + ".before_split")
open(SRC, "w", newline="").write(head + "".join(good))
for t in ("flash", "admin", "backup", "noisy"):
    k = f"Benign-{t}-"
    print(f"{t:7s} kept {sum(k in r for r in good):6d}   set aside {sum(k in r for r in bad):5d}")
