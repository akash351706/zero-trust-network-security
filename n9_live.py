"""Task 7c: the 210 runs of Task 7 again, with the capture fix. Rules: n9_prereg.md.
Same setup as n7_live.py (tabs 1 and 2 running; live scorer and bridge stopped).
    sudo ~/score-env/bin/python n9_live.py       (about 3 to 4 hours; run again to resume)"""
import inspect, os, random, sys
import joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls
import n7_live as L
import n7_plan as P

RUNS, STEPS = "n9_runs.csv", "n9_steps.csv"


def main():
    if "--immediate-mode" not in inspect.getsource(ls.capture):
        sys.exit("STOP: live_scorer.py does not have the capture fix")
    bundle = joblib.load("live_model.joblib")
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():                    # same clean-network check as Task 7
        L.in_host(pid, "tc", "qdisc", "del", "dev", h + "-eth0", "root")
        if "netem" in L.in_host(pid, "tc", "qdisc", "show", "dev", h + "-eth0").stdout:
            sys.exit("STOP: network delay still set on " + h)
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
    try:
        for i, (test, pol, r, pat, pre) in enumerate(todo, 1):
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
