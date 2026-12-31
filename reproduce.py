"""Task 9: rebuild the result tables from the saved raw data and compare them with the saved ones.
    python reproduce.py            (library versions: requirements-reproduce.txt; scikit-learn must be 1.7.2, as on the test VM)
Everything runs in a temporary copy, so no saved file is changed. Writes reproduce_report.txt.
A text result counts as the same if the rebuilt text matches the start of the saved file; lines added by hand
after it (notes and limits) are not rebuilt. Some older results files were typed up by hand with their own layout; for
those the script's printed output is kept in reproduce_expected/ (checked by eye against the hand-typed numbers on
31 Dec 2026) and must be rebuilt exactly. Exit code 1 if anything differs or a script fails."""
import os, shutil, subprocess, sys, tempfile, warnings
import numpy as np, pandas as pd
warnings.filterwarnings("ignore")

HERE = os.path.dirname(os.path.abspath(__file__))

# name, script (with arguments), saved files it must rebuild; "stdout:FILE" means every printed line must be in FILE,
# "expected:FILE" means the printed output must equal reproduce_expected/FILE
STEPS = [
    ("Condition estimator (p10)", "n1_condition_estimator.py", ["expected:part10_condition_estimator.txt"]),
    ("Condition signal (p10)", "n1_condition_signal.py", ["expected:part10_condition_signal.txt"]),
    ("Capture stall (p12)", "latency_capture_stall.py", ["expected:part12_capture_stall.txt"]),
    ("Slow runs (p12)", "latency_tail.py", ["expected:part12_latency_tail.txt"]),
    ("Attack speed E8 (p13)", "ablation_summary.py", ["expected:part13_speed.txt"]),
    ("Replay E8 (p13)", "ablation_replay.py", ["ablation_replay_results.csv"]),
    ("Evasion limit (p14)", "n3_frontier.py run 0.1 0.95", ["n3_frontier_results_ta0.1_tb0.95.csv"]),
    ("Evasion limit (p14)", "n3_frontier.py run 0.01 1.0", ["n3_frontier_results_ta0.01_tb1.0.csv"]),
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
                if ":" not in o and os.path.exists(os.path.join(work, o)):
                    os.remove(os.path.join(work, o))
            p = subprocess.run([sys.executable, "-W", "ignore", *script.split()], cwd=work, capture_output=True, text=True,
                               timeout=1800, env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": work})
            if p.returncode:
                failed += 1
                say(f"FAILED  {name} ({script}): {(p.stderr.strip().splitlines() or ['no message'])[-1][:200]}")
            for o in outputs:
                if o.startswith("stdout:"):
                    saved = set(lines(read(os.path.join(HERE, o[7:]))))
                    missing = [ln for ln in lines(p.stdout) if ln and ln not in saved]
                    label, why = o[7:], f"{len(missing)} printed lines not in the saved file" if missing else ""
                elif o.startswith("expected:"):
                    label = o[9:]
                    want = os.path.join(HERE, "reproduce_expected", label)
                    if os.environ.get("WRITE_EXPECTED"):
                        os.makedirs(os.path.dirname(want), exist_ok=True)
                        with open(want, "w", encoding="utf-8") as f:
                            f.write(p.stdout)
                    why = "" if lines(p.stdout) == lines(read(want)) else "printed output differs"
                elif not os.path.exists(os.path.join(work, o)):
                    label, why = o, "not written"
                elif o.endswith(".csv"):
                    label, why = o, same_csv(os.path.join(work, o), os.path.join(HERE, o))
                else:
                    label, why = o, same_text(read(os.path.join(work, o)), read(os.path.join(HERE, o)))
                failed += bool(why)
                say(f"{'DIFFERS' if why else 'SAME   '} {name:26s} {label}{'  <- ' + why if why else ''}")
                # a later step may read this file: give it the saved version back
                if ":" not in o:
                    shutil.copy(os.path.join(HERE, o), os.path.join(work, o))
    say(f"\n{'ALL SAME' if not failed else str(failed) + ' DIFFERENCES OR FAILURES'}")
    say("Not rebuilt here: parts 3 to 9, part 10 calibration table (made with an older live model that was later\n"
        "replaced), part 11, the LSTM results in part 12, part 13 stress test (live), parts 15, 16b and 17 to 19, the\n"
        "Phase 1.5 results and results_summary.txt. Several need public datasets that are not in the repository or were\n"
        "read from live runs. Recordings cannot be made again.")
    with open(os.path.join(HERE, "reproduce_report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
