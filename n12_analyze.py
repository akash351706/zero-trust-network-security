"""Task 6b analysis: the Task 6 code on the new data, then both side by side.  python n12_analyze.py"""
import os, shutil, subprocess, sys, tempfile
import pandas as pd

with tempfile.TemporaryDirectory() as td:
    for n in ("sessions", "windows", "flows"):
        src = f"n12_{n}.csv" if os.path.exists(f"n12_{n}.csv") else f"n12_{n}.csv.gz"
        shutil.copy(src, os.path.join(td, src.replace("n12_", "n1_")))
    for f in ("n1_analyze.py", "zt_engine.py"):
        shutil.copy(f, td)
    subprocess.run([sys.executable, "n1_analyze.py", "."], cwd=td, check=True, stdout=subprocess.DEVNULL)
    text = open(os.path.join(td, "results_part20_n1.txt"), encoding="utf-8").read()
    text = text.replace("TASK 6 - full N1 (rules in n1_prereg.md)", "TASK 6b - N1 recorded again (rules in n12_prereg.md)")
    shutil.copy(os.path.join(td, "n1_table.csv"), "n12_table.csv")
    shutil.copy(os.path.join(td, "n1_test_runs.csv"), "n12_test_runs.csv")
old, new = pd.read_csv("n1_table.csv"), pd.read_csv("n12_table.csv")
keys = ["score", "alpha", "method", "cond", "cls"]
m = old.merge(new, on=keys, suffixes=("_task6", "_task6b"))
m = m[(m.score == "p_raw") & (m.alpha == 0.05)]
cols = [c + s for c in ("coverage", "set_size", "leak", "false_blocks") for s in ("_task6", "_task6b")]
text += "\nTASK 6 (first capture) AGAINST TASK 6b (never-stopping capture), live model, alpha 0.05\n"
text += m[["method", "cond", "cls"] + cols].to_string(index=False) + "\n"
open("results_part26_n1_again.txt", "w", encoding="utf-8").write(text)
print(text)
