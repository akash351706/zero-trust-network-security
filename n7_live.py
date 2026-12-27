"""Task 7 live test (VM). Rules: task7_prereg.md (written before any run).
Needs: controller (tab 1), Mininet with the web server on h2 (tab 2), live scorer and AWS bridge STOPPED.
Usage:  sudo ~/score-env/bin/python n7_live.py smoke   (about 1 minute, files n7_smoke_*.csv)
        sudo ~/score-env/bin/python n7_live.py         (all tests, about 2 to 3 hours; run again to resume)
Attacker h1 sends SYN flows to h2 inside Mininet. Leak = SYN packets from h1 that arrive on h2's port."""
import os, random, signal, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import dpkt, joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls
import n7_plan as P

ATTACKER, WINDOW, QUIET = "10.0.0.1", 2, 0.3   # quiet windows are short: the engine counts windows, not seconds
SYN = ["hping3", "-S", "-p", "80"]


def in_host(pid, *cmd):
    return subprocess.run(["mnexec", "-a", pid] + list(cmd), capture_output=True, text=True)


def start_counter(tmp, iface):
    path = os.path.join(tmp, "count_" + iface + ".pcap")
    proc = subprocess.Popen(["tcpdump", "-n", "-U", "-s", "96", "-i", iface, "-w", path,
                             "tcp and src host 10.0.0.1 and tcp[13] == 2"], stdout=DEVNULL, stderr=DEVNULL)
    return proc, path


def stop_counter(proc, path):
    """Return the arrival times of the captured SYN packets."""
    proc.send_signal(signal.SIGINT)
    proc.wait(timeout=10)
    with open(path, "rb") as fh:
        return [ts for ts, _ in dpkt.pcap.Reader(fh)]


def one_window(bundle, engine, pid, n, length):
    """One capture window. n attack flows are sent 0.5 s after it starts."""
    sender = None
    if n:
        sender = subprocess.Popen(["mnexec", "-a", pid, "sh", "-c",
                                   "sleep 0.5; " + " ".join(SYN + ["-c", str(n), "-i", "u20000", "10.0.0.2"])],
                                  stdout=DEVNULL, stderr=DEVNULL)
    ls.WINDOW = length
    with tempfile.TemporaryDirectory() as td:
        df = ls.read_flows(ls.capture(td))
        scores = []
        if len(df):
            mine = df[df.SrcIP == ATTACKER]
            if len(mine):
                scores = list(ls.score(bundle, mine))
        ls.process_window(bundle, engine, df)
    if sender:
        sender.wait(timeout=10)
    st = ls.STATS[ATTACKER]
    return {"flows": st["flows"], "strong": st["strong"], "Te": st["Te"], "state": st["state"],
            "p_min": round(float(min(scores)), 4) if scores else None,
            "p_med": round(float(np.median(scores)), 4) if scores else None}


def reset(pid):
    H.send(f"UNBLOCK {ATTACKER} n7", f"UNLIMIT {ATTACKER} n7")
    time.sleep(3)


def one_run(bundle, pid, test, policy, run_no, pattern, preload):
    reset(pid)
    engine = P.make_engine(policy)
    if preload:
        state = P.steady_state(pattern)
        engine = P.make_engine(policy)             # constants back to this policy
        P.preload(engine, ATTACKER, state)
        if state[2] == "limited":                  # make the switch match the preloaded state
            H.send(f"RATELIMIT {ATTACKER} 1000 n7-preload")
    steps, block_step, missed, probe_t = [], None, 0, None
    with tempfile.TemporaryDirectory() as td:
        at_in, at_out = start_counter(td, "s1-eth1"), start_counter(td, "s1-eth2")
        time.sleep(0.7)
        t0 = time.time()
        if test == "L2":                           # free running: 5 flows per second for 12 s
            sender = subprocess.Popen(["mnexec", "-a", pid] + SYN + ["-c", "60", "-i", "u200000", "10.0.0.2"],
                                      stdout=DEVNULL, stderr=DEVNULL)
            i = 0
            while sender.poll() is None:
                i += 1
                w = one_window(bundle, engine, pid, 0, WINDOW)
                steps.append(dict(step=i, sent=None, **w))
                if block_step is None and w["state"] == "blocked":
                    block_step = i
        else:
            for i, n in enumerate(pattern, 1):
                w = one_window(bundle, engine, pid, n, WINDOW if n else QUIET)
                steps.append(dict(step=i, sent=n, **w))
                missed += bool(n) and w["strong"] < n
                if w["state"] == "blocked":
                    block_step = i
                    break
            if block_step:                         # probes: nothing may reach h2 now
                time.sleep(0.5)
                probe_t = time.time()
                in_host(pid, *SYN, "-c", "3", "-i", "u100000", "10.0.0.2")
        time.sleep(0.7)
        sent_t, got_t = stop_counter(*at_in), stop_counter(*at_out)
    before = lambda ts: sum(1 for t in ts if probe_t is None or t < probe_t)
    row = dict(test=test, policy=policy, run=run_no, windows=len(steps), blocked=block_step is not None,
               block_step=block_step, sent=before(sent_t), leak=before(got_t),
               probe_sent=len(sent_t) - before(sent_t), probe_arrived=len(got_t) - before(got_t),
               missed_windows=int(missed), seconds=round(time.time() - t0, 1))
    for s in steps:
        s.update(test=test, policy=policy, run=run_no)
    return row, steps


def append(path, rows):
    pd.DataFrame(rows).to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def main():
    smoke = "smoke" in sys.argv
    runs_csv, steps_csv = (("n7_smoke_runs.csv", "n7_smoke_steps.csv") if smoke
                           else ("n7_runs.csv", "n7_steps.csv"))
    if smoke:
        for f in (runs_csv, steps_csv):
            if os.path.exists(f):
                os.remove(f)
    bundle = joblib.load("live_model.joblib")
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():                    # clean network: remove any delay left from Task 6
        in_host(pid, "tc", "qdisc", "del", "dev", h + "-eth0", "root")
        if "netem" in in_host(pid, "tc", "qdisc", "show", "dev", h + "-eth0").stdout:
            sys.exit("STOP: network delay still set on " + h)
    pid = pids["h1"]
    if smoke:
        jobs = [("L1", "current", 1, P.TESTS["L1"][1], False), ("burst5", "current", 1, [5], False),
                ("L2", "current", 1, None, False), ("L1", "B2", 1, P.TESTS["L1"][1], False)]
    else:
        jobs = [(t, pol, r, pat, t == "best" and pol == "current") for t, (pols, pat, n) in P.TESTS.items()
                for pol in pols for r in range(1, n + 1)]
        first = [j for j in jobs if j[0] == "L1"] + [("L2", pol, r, None, False)
                                                     for pol in P.POLICIES for r in range(1, 11)]
        random.Random(0).shuffle(first)            # policies mixed in time
        jobs = first + [j for j in jobs if j[0] != "L1"]
    done = set()
    if os.path.exists(runs_csv):
        old = pd.read_csv(runs_csv)
        done = set(zip(old.test, old.policy, old.run))
    todo = [j for j in jobs if (j[0], j[1], j[2]) not in done]
    print(f"{len(todo)} runs to do, {len(done)} already done", flush=True)
    try:
        for i, (test, pol, r, pat, pre) in enumerate(todo, 1):
            row, steps = one_run(bundle, pid, test, pol, r, pat, pre)
            append(steps_csv, steps)
            append(runs_csv, [row])                # run row written last (resume)
            p = [s["p_med"] for s in steps if s["p_med"] is not None]
            print(f"[{i}/{len(todo)}] {test:6s} {pol:7s} run {r:2d}  blocked={row['blocked']!s:5s} at {row['block_step']}"
                  f"  sent={row['sent']} leak={row['leak']} probes_arrived={row['probe_arrived']}"
                  f" missed={row['missed_windows']} p={np.median(p) if p else float('nan'):.3f} {row['seconds']:.0f}s",
                  flush=True)
    finally:
        reset(pid)
    print("done. files:", runs_csv, steps_csv)


if __name__ == "__main__":
    main()
