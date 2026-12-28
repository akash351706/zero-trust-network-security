"""Task 7e: the 210 runs of Task 7 again, with the never-stopping capture. Rules: n11_prereg.md.
Same setup as before (tabs 1 and 2 running; live scorer and bridge stopped). Runs the check first.
    sudo ~/score-env/bin/python n11_live.py       (run again to resume)"""
import os, random, subprocess, sys, tempfile, threading, time, types
import joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls
import n7_live as L
import n7_plan as P
import n11_check

RUNS, STEPS = "n11_runs.csv", "n11_steps.csv"
real_capture = ls.capture


class Sender:
    """The fast test takes windows while the sender is alive. With late handover that would miss the last
    second or so, so it stays "alive" until a window that ends after the sender has finished."""
    def __init__(self, proc):
        self.proc, self.end = proc, None
        threading.Thread(target=self._watch, daemon=True).start()

    def _watch(self):
        self.proc.wait()
        self.end = time.time()

    def poll(self):
        if self.end is None or ls._LAST_END is None or ls._LAST_END < self.end:
            return None
        return 0


def harness_popen(cmd, **kw):
    proc = subprocess.Popen(cmd, **kw)
    return Sender(proc) if "u200000" in cmd else proc      # u200000 = the fast-test sender


def harness_capture(tmpdir):
    ls.MARGIN = 0.0 if ls.WINDOW == L.QUIET else 1.1   # nothing is sent in a quiet window
    return real_capture(tmpdir)


def main():
    if not hasattr(ls, "restart_windows"):
        sys.exit("STOP: live_scorer.py is not the never-stopping version")
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():
        L.in_host(pid, "tc", "qdisc", "del", "dev", h + "-eth0", "root")
        if "netem" in L.in_host(pid, "tc", "qdisc", "show", "dev", h + "-eth0").stdout:
            sys.exit("STOP: network delay still set on " + h)
    if not os.path.exists(RUNS) and not n11_check.main():
        sys.exit("STOP: check failed, the long run is not started. Send a photo.")
    ls.capture = harness_capture
    L.subprocess = types.SimpleNamespace(Popen=harness_popen, run=subprocess.run)
    bundle = joblib.load("live_model.joblib")
    pid = pids["h1"]
    jobs = [(t, pol, r, pat, t == "best" and pol == "current") for t, (pols, pat, n) in P.TESTS.items()
            for pol in pols for r in range(1, n + 1)]
    first = [j for j in jobs if j[0] == "L1"] + [("L2", pol, r, None, False)
                                                 for pol in P.POLICIES for r in range(1, 11)]
    random.Random(0).shuffle(first)                # same order as Task 7
    jobs = first + [j for j in jobs if j[0] != "L1"]
    done = set()
    if os.path.exists(RUNS):
        old = pd.read_csv(RUNS)
        done = set(zip(old.test, old.policy, old.run))
    todo = [j for j in jobs if (j[0], j[1], j[2]) not in done]
    print(f"{len(todo)} runs to do, {len(done)} already done", flush=True)
    with tempfile.TemporaryDirectory() as td:
        ls.WINDOW = 1
        real_capture(td)                           # captures are running before the first run
    try:
        for i, (test, pol, r, pat, pre) in enumerate(todo, 1):
            ls.CONTIGUOUS = test == "L2"
            ls.restart_windows()
            row, steps = L.one_run(bundle, pid, test, pol, r, pat, pre)
            L.append(STEPS, steps)
            L.append(RUNS, [row])                  # run row written last (resume)
            p = [s["p_med"] for s in steps if s["p_med"] is not None]
            print(f"[{i}/{len(todo)}] {test:6s} {pol:7s} run {r:2d}  blocked={row['blocked']!s:5s} at {row['block_step']}"
                  f"  sent={row['sent']} leak={row['leak']} probes_arrived={row['probe_arrived']}"
                  f" missed={row['missed_windows']} p={np.median(p) if p else float('nan'):.3f} {row['seconds']:.0f}s",
                  flush=True)
    finally:
        L.reset(pid)
    print("done. files:", RUNS, STEPS)


if __name__ == "__main__":
    main()
