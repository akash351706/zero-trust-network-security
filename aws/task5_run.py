"""Task 5 runs: a SYN flood from h3 (inside Mininet only) -> detector decides -> SDN blocks -> the bridge blocks on AWS.
Needs: controller, Mininet with web server, aws/aws_bridge.py running; live scorer STOPPED; probe.py running on the attacker EC2.
Run in the repo folder:  sudo ~/score-env/bin/python task5_run.py LABEL [runs=N]     LABEL = rehearsal | T5a | T5b | T5c
Every run is appended to task5_runs.csv. Nothing is deleted."""
import csv, json, os, socket, struct, subprocess, sys, tempfile, time
from subprocess import DEVNULL

sys.path.insert(0, os.getcwd())
import joblib
import latency_harness as H
import live_scorer as ls
from zt_engine import TrustEngine

IP, VICTIM, OUT = "10.0.0.3", "10.0.0.2", "task5_runs.csv"
ATTACK = ["timeout", "20", "hping3", "-S", "--flood", "-p", "80", VICTIM]
TIMEOUT, HOLD, COOL = 25, 20, 15
COLS = "label run t_attack t_engine_block t_sdn_block ping_before_ok ping_blocked_ok t_release ping_after_ok clock_offset_s".split()


def clock_offset():
    """Seconds to add to the VM clock to get internet time (SNTP). None if not reachable."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        t0 = time.time()
        s.sendto(b"\x1b" + 47 * b"\0", ("time.google.com", 123))
        data = s.recv(48)
        t1 = time.time()
        sec, frac = struct.unpack("!II", data[40:48])
        return round(sec - 2208988800 + frac / 2 ** 32 - (t0 + t1) / 2, 3)
    except OSError:
        return None


def ping(pid):
    return subprocess.call(["mnexec", "-a", pid, "ping", "-c", "1", "-W", "1", VICTIM], stdout=DEVNULL, stderr=DEVNULL) == 0


def sdn_block_time(t0, audit=H.AUDIT):
    if not os.path.exists(audit):
        return None
    with open(audit) as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ip") == IP and r.get("action") == "BLOCK" and r["t"] >= t0:
                return r["t"]
    return None


def release():
    H.send(f"UNBLOCK {IP} harness", f"UNLIMIT {IP} harness")
    return time.time()


def one_run(bundle, pid):
    engine = TrustEngine()
    before = ping(pid)
    t0 = time.time()
    proc = subprocess.Popen(["mnexec", "-a", pid] + ATTACK, stdout=DEVNULL, stderr=DEVNULL)
    t_engine = None
    try:
        while time.time() - t0 < TIMEOUT and t_engine is None:
            with tempfile.TemporaryDirectory() as td:
                df = ls.read_flows(ls.capture(td))
            ls.process_window(bundle, engine, df[df["SrcIP"] == IP] if len(df) else df)
            if ls.STATS.get(IP, {}).get("state") == "blocked":
                t_engine = time.time()
    finally:
        proc.terminate()
        subprocess.call(["pkill", "-f", "hping3"], stdout=DEVNULL, stderr=DEVNULL)
    time.sleep(2)
    t_sdn = sdn_block_time(t0)
    blocked_ping = ping(pid)
    time.sleep(HOLD)
    t_release = release()
    time.sleep(2)
    return {"t_attack": round(t0, 3), "t_engine_block": t_engine and round(t_engine, 3), "t_sdn_block": t_sdn,
            "ping_before_ok": int(before), "ping_blocked_ok": int(blocked_ping), "t_release": round(t_release, 3),
            "ping_after_ok": int(ping(pid))}


def main():
    label = sys.argv[1]
    assert label in ("rehearsal", "T5a", "T5b", "T5c"), "label must be rehearsal, T5a, T5b or T5c"
    runs = int(next((a.split("=")[1] for a in sys.argv[2:] if a.startswith("runs=")), 1))
    bundle = joblib.load("live_model.joblib")
    ls.WINDOW = 2
    pid = H.host_pid("h3")
    offset = clock_offset()
    print("TASK 5", label, " h3 pid:", pid, " runs:", runs, " VM clock offset (s):", offset, flush=True)
    release()
    time.sleep(5)
    for i in range(1, runs + 1):
        row = {"label": label, "run": i, "clock_offset_s": offset, **one_run(bundle, pid)}
        new = not os.path.exists(OUT)
        with open(OUT, "a", newline="") as f:
            w = csv.DictWriter(f, COLS)
            if new:
                w.writeheader()
            w.writerow(row)
        ok = row["t_sdn_block"] and row["ping_before_ok"] and not row["ping_blocked_ok"] and row["ping_after_ok"]
        took = f"{row['t_sdn_block'] - row['t_attack']:.1f} s" if row["t_sdn_block"] else "NO BLOCK"
        print(f"  run {i}: SDN block {took}  ping before/blocked/after = {row['ping_before_ok']}/{row['ping_blocked_ok']}/"
              f"{row['ping_after_ok']}  {'ok' if ok else 'CHECK'}", flush=True)
        time.sleep(COOL)
    print("done. appended to", OUT)


if __name__ == "__main__":
    main()
