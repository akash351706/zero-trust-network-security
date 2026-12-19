"""Latency harness: runs each attack several times and measures attack start -> first RATELIMIT/BLOCK.
Run in the VM as root, in the repo folder, with Mininet (tab 2) and the controller (tab 1) running
and the normal live scorer (tab 3) STOPPED:
    sudo ~/score-env/bin/python latency_harness.py quick     # 1 run per attack, 2 s window (about 3 min)
    sudo ~/score-env/bin/python latency_harness.py           # 5 runs per attack, windows 2 s and 1 s
    sudo ~/score-env/bin/python latency_harness.py slowloris syn_flood runs=5 debug
        # only the named attacks, 5 runs each, 2 s window, print one line per capture window
Every capture window is also saved to latency_windows_v3.csv (flows seen, scores, trust, attack tool alive?,
seconds spent in capture / flow extraction / scoring, VM load average).
Results go to latency_runs_v2.csv. Two numbers per run:
  delay_s    = controller audit-log time of the first RATELIMIT/BLOCK for h1 minus the attack start (wall clock).
               The controller polls its command file every 0.2 s, so this includes up to 0.2 s of that.
  decision_s = time (monotonic clock, cannot jump) at the end of the first capture window in which the
               trust engine had already limited or blocked h1.
clock_jump_s = largest difference between the wall clock and the monotonic clock during the run.
               A value above about 1 s means the VM clock jumped or the VM stalled: do not trust that run's delay_s."""
import json, os, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import joblib
import pandas as pd
import live_scorer as ls
from zt_engine import TrustEngine

ATTACKER = "10.0.0.1"
CMD_FILE = "/tmp/zt_cmds.txt"
AUDIT = "audit_log.jsonl"
WINDOWS_CSV = "latency_windows_v3.csv"
RUNS_CSV = "latency_runs_v2.csv"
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


def one_run(bundle, attack, window, pid, debug=False):
    ls.WINDOW = window
    engine = TrustEngine()                      # fresh trust = 1.00 for every run
    t0 = time.time()                            # wall clock: compared with controller audit times
    m0 = time.monotonic()                       # monotonic clock: cannot jump
    proc = subprocess.Popen(["mnexec", "-a", pid] + ATTACKS[attack], stdout=DEVNULL, stderr=DEVNULL)
    hit = None
    wins = []
    decision = None
    while time.monotonic() - m0 < TIMEOUT:
        with tempfile.TemporaryDirectory() as td:
            c0 = time.monotonic()
            files = ls.capture(td)
            c1 = time.monotonic()
            sizes = {i: os.path.getsize(p) for i, p in files}
            df = ls.read_flows(files)
            c2 = time.monotonic()
            ls.process_window(bundle, engine, df)
            c3 = time.monotonic()
        mono = time.monotonic() - m0
        wall = time.time() - t0
        st = ls.STATS.get(ATTACKER, {})
        w = {"win": len(wins) + 1, "t_s": round(mono, 2), "wall_s": round(wall, 2),
             "clock_skew_s": round(wall - mono, 2), "cap_s": round(c1 - c0, 2), "read_s": round(c2 - c1, 2),
             "score_s": round(c3 - c2, 2), "load1": round(os.getloadavg()[0], 2), "total_flows": len(df),
             "h1_pcap_bytes": sizes.get("s1-eth1", 0), "h1_flows": st.get("flows", 0),
             "h1_strong": st.get("strong", 0), "h1_max_p": st.get("max_p", 0.0),
             "h1_mean_p": st.get("mean_p", 0.0), "Te": st.get("Te", 1.0), "state": st.get("state", ""),
             "attack_poll": proc.poll()}           # None = attack tool still running
        wins.append(w)
        if decision is None and w["state"] in ("limited", "blocked"):
            decision = w["t_s"]
        if debug:
            print(f"      win {w['win']:2d} t={w['t_s']:5.1f}s cap={w['cap_s']:4.1f} read={w['read_s']:4.1f} score={w['score_s']:4.1f} load={w['load1']:4.1f} pcap={w['h1_pcap_bytes']:7d}B "
                  f"flows={w['h1_flows']:5d} strong={w['h1_strong']:5d} max_p={w['h1_max_p']:.2f} Te={w['Te']:.2f} "
                  f"{w['state']} tool={'running' if w['attack_poll'] is None else 'exit ' + str(w['attack_poll'])}", flush=True)
        hit = first_action(t0)
        if hit:
            break
    end_skew = round((time.time() - t0) - (time.monotonic() - m0), 2)
    jump = max([abs(w["clock_skew_s"]) for w in wins] + [abs(end_skew)])
    proc.terminate()
    for name in ("hping3", "slowhttptest", "nmap"):
        subprocess.call(["pkill", "-f", name], stdout=DEVNULL, stderr=DEVNULL)
    clean()
    time.sleep(COOL)
    return t0, hit, wins, decision, round(jump, 2)


def summary(df):
    g = df.groupby(["attack", "window_s"])
    out = g.agg(runs=("run", "count"), detected=("delay_s", "count"),
                median_s=("delay_s", "median"), max_s=("delay_s", "max"),
                dec_median_s=("decision_s", "median"), dec_max_s=("decision_s", "max"),
                jump_max_s=("clock_jump_s", "max")).round(2)
    return out


def main():
    args = sys.argv[1:]
    quick = "quick" in args
    debug = "debug" in args
    names = [a for a in args if a in ATTACKS] or list(ATTACKS)
    runs_arg = [a for a in args if a.startswith("runs=")]
    custom = bool(runs_arg) or names != list(ATTACKS)
    runs = int(runs_arg[0].split("=")[1]) if runs_arg else (1 if quick else 5)
    windows = [2] if (quick or custom) else [2, 1]
    bundle = joblib.load("live_model.joblib")
    pid = host_pid("h1")
    print("h1 pid:", pid, " attacks:", names, " runs per attack:", runs, " windows:", windows, flush=True)
    clean()
    time.sleep(2)
    rows, wrows = [], []
    for window in windows:
        for attack in names:
            for i in range(1, runs + 1):
                t0, hit, wins, decision, jump = one_run(bundle, attack, window, pid, debug)
                delay = round(hit["t"] - t0, 2) if hit else None
                rows.append({"attack": attack, "window_s": window, "run": i, "delay_s": delay,
                             "action": hit["action"] if hit else "MISS", "t0": round(t0, 3),
                             "decision_s": decision, "clock_jump_s": jump})
                for w in wins:
                    wrows.append({"attack": attack, "window_s": window, "run": i, "t0": round(t0, 3), **w})
                print(f"  {attack:10s} window={window}s run {i}: " +
                      (f"{delay} s ({hit['action']})" if hit else "MISS (no reaction in %d s)" % TIMEOUT) +
                      f"   decision={decision} s  clock_jump={jump} s", flush=True)
    df = pd.DataFrame(rows)
    df.to_csv(RUNS_CSV, mode="a", header=not os.path.exists(RUNS_CSV), index=False)
    pd.DataFrame(wrows).to_csv(WINDOWS_CSV, mode="a", header=not os.path.exists(WINDOWS_CSV), index=False)
    print("\nSUMMARY (seconds from attack start to first RATELIMIT/BLOCK)")
    print(summary(df).to_string())
    print("\nsaved to " + RUNS_CSV + " and " + WINDOWS_CSV)


if __name__ == "__main__":
    main()