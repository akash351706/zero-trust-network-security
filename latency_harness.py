"""Latency harness: runs each attack several times and measures attack start -> first RATELIMIT/BLOCK.
Run in the VM as root, in the repo folder, with Mininet (tab 2) and the controller (tab 1) running
and the normal live scorer (tab 3) STOPPED:
    sudo ~/score-env/bin/python latency_harness.py quick     # 1 run per attack, 2 s window (about 3 min)
    sudo ~/score-env/bin/python latency_harness.py           # 5 runs per attack, windows 2 s and 1 s
Delay = controller audit-log time of the first RATELIMIT/BLOCK for h1 minus the time the attack process was started.
The controller polls its command file every 0.2 s, so delays include up to 0.2 s of that."""
import json, os, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import joblib
import pandas as pd
import live_scorer as ls
from zt_engine import TrustEngine

ATTACKER = "10.0.0.1"
CMD_FILE = "/tmp/zt_cmds.txt"
AUDIT = "audit_log.jsonl"
TIMEOUT = 25     # seconds to wait for a reaction before calling the run a miss
COOL = 8         # seconds of quiet between runs
ATTACKS = {
    "syn_flood": ["timeout", "15", "hping3", "-S", "--flood", "-p", "80", "10.0.0.2"],
    "udp_flood": ["timeout", "15", "hping3", "--udp", "--flood", "-p", "80", "10.0.0.2"],
    "slowloris": ["timeout", "30", "slowhttptest", "-c", "200", "-H", "-i", "5", "-r", "50", "-t", "GET",
                  "-u", "http://10.0.0.2/", "-x", "24", "-p", "3", "-l", "28", "-o", "/tmp/slow_h"],
    "port_scan": ["timeout", "30", "nmap", "-sS", "-p", "1-2000", "-T4", "10.0.0.2"],
}


def host_pid(name):
    out = subprocess.check_output(["pgrep", "-f", "mininet:" + name]).decode().split()
    return out[0]


def send(*lines):
    with open(CMD_FILE, "a") as f:
        for ln in lines:
            f.write(ln + "\n")


def clean():
    send(f"UNBLOCK {ATTACKER} harness", f"UNLIMIT {ATTACKER} harness")


def first_action(t0, audit=AUDIT):
    best = None
    if not os.path.exists(audit):
        return None
    with open(audit) as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ip") == ATTACKER and r.get("action") in ("RATELIMIT", "BLOCK") and r["t"] >= t0:
                if best is None or r["t"] < best["t"]:
                    best = r
    return best


def one_run(bundle, attack, window, pid):
    ls.WINDOW = window
    engine = TrustEngine()                      # fresh trust = 1.00 for every run
    t0 = time.time()
    proc = subprocess.Popen(["mnexec", "-a", pid] + ATTACKS[attack], stdout=DEVNULL, stderr=DEVNULL)
    hit = None
    while time.time() - t0 < TIMEOUT:
        with tempfile.TemporaryDirectory() as td:
            files = ls.capture(td)
            df = ls.read_flows(files)
            ls.process_window(bundle, engine, df)
        hit = first_action(t0)
        if hit:
            break
    proc.terminate()
    for name in ("hping3", "slowhttptest", "nmap"):
        subprocess.call(["pkill", "-f", name], stdout=DEVNULL, stderr=DEVNULL)
    clean()
    time.sleep(COOL)
    return t0, hit


def summary(df):
    g = df.groupby(["attack", "window_s"])
    out = g.agg(runs=("run", "count"), detected=("delay_s", "count"),
                mean_s=("delay_s", "mean"), median_s=("delay_s", "median"),
                min_s=("delay_s", "min"), max_s=("delay_s", "max")).round(2)
    return out


def main():
    quick = len(sys.argv) > 1 and sys.argv[1] == "quick"
    runs = 1 if quick else 5
    windows = [2] if quick else [2, 1]
    bundle = joblib.load("live_model.joblib")
    pid = host_pid("h1")
    print("h1 pid:", pid, " runs per attack:", runs, " windows:", windows, flush=True)
    clean()
    time.sleep(2)
    rows = []
    for window in windows:
        for attack in ATTACKS:
            for i in range(1, runs + 1):
                t0, hit = one_run(bundle, attack, window, pid)
                delay = round(hit["t"] - t0, 2) if hit else None
                rows.append({"attack": attack, "window_s": window, "run": i, "delay_s": delay,
                             "action": hit["action"] if hit else "MISS", "t0": round(t0, 3)})
                print(f"  {attack:10s} window={window}s run {i}: " +
                      (f"{delay} s ({hit['action']})" if hit else "MISS (no reaction in %d s)" % TIMEOUT), flush=True)
    df = pd.DataFrame(rows)
    df.to_csv("latency_runs.csv", mode="a", header=not os.path.exists("latency_runs.csv"), index=False)
    print("\nSUMMARY (seconds from attack start to first RATELIMIT/BLOCK)")
    print(summary(df).to_string())
    print("\nsaved to latency_runs.csv")


if __name__ == "__main__":
    main()