"""Task 9: rebuild the result tables from the saved raw data and compare them with the saved ones.
    python reproduce.py            (needs numpy, pandas, scipy, scikit-learn, joblib)
Everything runs in a temporary copy, so no saved file is changed. Writes reproduce_report.txt.
A text result counts as the same if the rebuilt text matches the start of the saved file; lines added by hand
after it (notes and limits) are not rebuilt. Exit code 1 if anything differs or a script fails."""
import os, shutil, subprocess, sys, tempfile
import numpy as np, pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))

# name, script, saved files it must rebuild; "stdout:FILE" means every printed line must be in FILE
STEPS = [
    ("N1 first recording", "n1_analyze.py", ["n1_table.csv", "n1_test_runs.csv", "results_part20_n1.txt"]),
    ("N1 recorded again", "n12_analyze.py", ["n12_table.csv", "n12_test_runs.csv", "results_part26_n1_again.txt"]),
    ("N3/N2 live, capture 1", "n7_analyze.py", ["n7_table.csv", "results_part21_n3_n2.txt"]),
    ("Capture diagnosis", "n8_analyze.py", ["stdout:results_part22_diag.txt"]),
    ("N3/N2 live, capture 2", "n9_analyze.py", ["n9_table.csv", "results_part23_rerun.txt"]),
    ("Flow timing check", "n10_analyze.py", ["stdout:results_part24_timing.txt"]),
    ("N3/N2 live, capture 3", "n11_analyze.py", ["n11_table.csv", "results_part25_continuous.txt"]),
    ("Latency model", "latency_model.py", ["latency_model_check.csv"]),
    ("Difficult normal traffic", "hard_replay.py", ["task3_runs.csv", "results_part16_task3.txt"]),
    ("Delay tests, first run", "t8_analyze.py", ["t8_e4_table.csv", "t8_e5_table.csv", "t8_window_table.csv",
                                                 "t8_e6_table.csv", "results_part27_task8.txt"]),
    ("Delay tests, repeat", "t8b_analyze.py", ["t8b_e4_table.csv", "t8b_e5_table.csv", "results_part28_task8b.txt"]),
    ("AWS timing", "t8aws_analyze.py", ["results_part29_task8aws.txt"]),
    ("Ablation, harder traffic", "t9_analyze.py", ["t9_runs.csv", "t9_table.csv", "results_part30_task9.txt"]),
]


def same_csv(a, b):
    x, y = pd.read_csv(a), pd.read_csv(b)
    if list(x.columns) != list(y.columns) or len(x) != len(y):
        return f"shape {x.shape} against saved {y.shape}"
    for c in x.columns:
        if pd.api.types.is_numeric_dtype(x[c]) and pd.api.types.is_numeric_dtype(y[c]):
            bad = ~np.isclose(x[c].astype(float), y[c].astype(float), rtol=1e-6, atol=1e-9, equal_nan=True)
        else:
            bad = (x[c].fillna("").astype(str) != y[c].fillna("").astype(str)).values   # empty equals empty
        if bad.any():
            return f"column {c}: {int(bad.sum())} values differ"
    return ""


def lines(text):
    return [ln.rstrip() for ln in text.replace("\r\n", "\n").strip().split("\n")]


def same_text(new, old):
    a, b = lines(new), lines(old)
    for i, ln in enumerate(a):
        if i >= len(b) or b[i] != ln:
            return f"line {i + 1} differs: rebuilt '{ln[:70]}' | saved '{(b[i] if i < len(b) else '')[:70]}'"
    return ""


def read(path):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        return f.read()


def main():
    report, failed = [], 0
    def say(s=""):
        print(s, flush=True); report.append(s)
    with tempfile.TemporaryDirectory() as td:
        work = os.path.join(td, "w")
        shutil.copytree(HERE, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv", "data", "sessions"))
        if not os.path.exists(os.path.join(work, "live_flows.csv")):
            pd.read_csv(os.path.join(work, "live_flows.csv.gz"), float_precision="round_trip").to_csv(
                os.path.join(work, "live_flows.csv"), index=False)
        # The saved latency table (23 Dec) was made before 96 more windows were added to these two files.
        # Both files only grew at the end, so the first rows are exactly the data it used.
        for fname, rows in (("latency_windows_v3.csv", 945), ("latency_runs_v2.csv", 305)):
            with open(os.path.join(HERE, fname), "rb") as f:
                head = f.read().splitlines(True)[:rows + 1]
            with open(os.path.join(work, fname), "wb") as f:
                f.writelines(head)
        for name, script, outputs in STEPS:
            for o in outputs:                       # remove the saved copy, so that it must really be rebuilt
                if not o.startswith("stdout:") and os.path.exists(os.path.join(work, o)):
                    os.remove(os.path.join(work, o))
            p = subprocess.run([sys.executable, "-W", "ignore", script], cwd=work, capture_output=True, text=True,
                               timeout=1800, env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": work})
            if p.returncode:
                failed += 1
                say(f"FAILED  {name} ({script}): {(p.stderr.strip().splitlines() or ['no message'])[-1][:200]}")
            for o in outputs:
                if o.startswith("stdout:"):
                    saved = set(lines(read(os.path.join(HERE, o[7:]))))
                    missing = [ln for ln in lines(p.stdout) if ln and ln not in saved]
                    label, why = o[7:], f"{len(missing)} printed lines not in the saved file" if missing else ""
                elif not os.path.exists(os.path.join(work, o)):
                    label, why = o, "not written"
                elif o.endswith(".csv"):
                    label, why = o, same_csv(os.path.join(work, o), os.path.join(HERE, o))
                else:
                    label, why = o, same_text(read(os.path.join(work, o)), read(os.path.join(HERE, o)))
                failed += bool(why)
                say(f"{'DIFFERS' if why else 'SAME   '} {name:26s} {label}{'  <- ' + why if why else ''}")
                # a later step may read this file: give it the saved version back
                if not o.startswith("stdout:"):
                    shutil.copy(os.path.join(HERE, o), os.path.join(work, o))
    say(f"\n{'ALL SAME' if not failed else str(failed) + ' DIFFERENCES OR FAILURES'}")
    say("Not rebuilt here: parts 3 to 11 and the Phase 1.5 results (they need the public datasets, which are not in the\n"
        "repository), the results read from live runs only (parts 7, 9, 12 to 15, 17 to 19), and the recordings.")
    with open(os.path.join(HERE, "reproduce_report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
