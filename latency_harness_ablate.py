"""Latency harness with a chosen decision-logic variant (E8 live ablation). Scorer STOPPED, Mininet and controller running.
Usage:  sudo ~/score-env/bin/python latency_harness_ablate.py VARIANT [attack ...] runs=N [debug]
        VARIANT = full | nogate | threshold
Results go to ablation_VARIANT_runs.csv and ablation_VARIANT_windows.csv (not into the latency files)."""
import sys
variant = sys.argv.pop(1)
assert variant in ("full", "nogate", "threshold"), "variant must be full, nogate or threshold"
import latency_harness as H
import ablation_engines as A
H.TrustEngine = {"full": H.TrustEngine, "nogate": A.NoGateEngine, "threshold": A.ThresholdEngine}[variant]
H.RUNS_CSV = f"ablation_{variant}_runs.csv"
H.WINDOWS_CSV = f"ablation_{variant}_windows.csv"
if __name__ == "__main__":
    print("ABLATION VARIANT:", variant, flush=True)
    H.main()
