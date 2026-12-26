"""Task 3 collection (VM). Records flows of DIFFICULT NORMAL traffic from h3 to the web server h2. No engine runs here, nothing is blocked.
Needs: Mininet running, web server on h2 started from the repo folder (h2 python3 -m http.server 80 > /dev/null 2>&1 &), scorer STOPPED.
Usage:  sudo ~/score-env/bin/python hard_collect.py TYPE [runs=10] [dur=40]
        TYPE = flash | admin | backup | noisy
  flash : 20 parallel threads request pages for the first 20 s of the run
  admin : benign service check, nmap -n -sT of 5 ports every 4 s (-n added 26 Dec, see task3_collection_notes.md)
  backup: repeated large download (backup.bin, rate limited to 4 MB/s)
  noisy : random web requests while h3's link has delay 300ms 60ms, loss 20%
Flows go to hard_flows.csv (NOT live_flows.csv, which trained the model). Run = Benign-TYPE-NN. Fixed before any result; not tuned."""
import os, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import pandas as pd
import latency_harness as H
import live_scorer as ls

typ = sys.argv[1]
assert typ in ("flash", "admin", "backup", "noisy")
args = sys.argv[2:]
runs = int(next((a.split("=")[1] for a in args if a.startswith("runs=")), 10))
dur = int(next((a.split("=")[1] for a in args if a.startswith("dur=")), 40))
IP, DEV, COOL, OUT = "10.0.0.3", "h3-eth0", 8, "hard_flows.csv"
GEN = f"/tmp/zt_hard_{typ}.py"
CODE = {
"flash": '''import sys, threading, time, urllib.request
dur, seed = float(sys.argv[1]), int(sys.argv[2]); end = time.time() + min(20.0, dur)
def w():
    while time.time() < end:
        try: urllib.request.urlopen("http://10.0.0.2/", timeout=5).read()
        except Exception: pass
ts = [threading.Thread(target=w) for _ in range(20)]
[t.start() for t in ts]; [t.join() for t in ts]
time.sleep(max(0.0, dur - 20.0))
''',
"admin": '''import subprocess, sys, time
dur = float(sys.argv[1]); end = time.time() + dur
while time.time() < end:
    subprocess.call(["nmap", "-n", "-sT", "-p", "22,80,443,8080,8443", "10.0.0.2"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
''',
"backup": '''import subprocess, sys, time
dur = float(sys.argv[1]); end = time.time() + dur
while time.time() < end:
    subprocess.call(["curl", "-s", "--limit-rate", "4M", "-m", str(int(max(5, end - time.time()))), "-o", "/dev/null", "http://10.0.0.2/backup.bin"])
''',
"noisy": '''import random, sys, time, urllib.request
dur, seed = float(sys.argv[1]), int(sys.argv[2]); random.seed(seed); end = time.time() + dur
pages = ["", "zt_engine.py", "live_scorer.py", "latency_harness.py", "extract_flows.py"]
while time.time() < end:
    try: urllib.request.urlopen("http://10.0.0.2/" + random.choice(pages), timeout=5).read()
    except Exception: pass
    time.sleep(random.expovariate(1.0 / random.uniform(0.3, 2.0)))
''',
}[typ]


def tc(pid, verb, spec=""):
    cmd = ["mnexec", "-a", pid, "tc", "qdisc", verb, "dev", DEV, "root"] + (["netem"] + spec.split() if verb == "add" else [])
    subprocess.call(cmd, stdout=DEVNULL, stderr=DEVNULL)


def main():
    if typ == "backup" and not os.path.exists("backup.bin"):
        subprocess.call("head -c 100M /dev/urandom > backup.bin", shell=True)
        print("created backup.bin (100 MB). Restart the web server on h2 is NOT needed; it serves the folder.", flush=True)
    open(GEN, "w").write(CODE)
    ls.WINDOW = 2
    pid = H.host_pid("h3")
    print("HARD TRAFFIC", typ, " h3 pid:", pid, " runs:", runs, " seconds per run:", dur, flush=True)
    H.send(f"UNBLOCK {IP} harness", f"UNLIMIT {IP} harness")
    time.sleep(2)
    for i in range(1, runs + 1):
        run = f"Benign-{typ}-{i:02d}"
        if typ == "noisy":
            tc(pid, "add", "delay 300ms 60ms loss 20%")
        proc = subprocess.Popen(["mnexec", "-a", pid, "python3", GEN, str(dur + 4), str(2000 + i)], stdout=DEVNULL, stderr=DEVNULL)
        m0, total = time.monotonic(), 0
        while time.monotonic() - m0 < dur:
            with tempfile.TemporaryDirectory() as td:
                df = ls.read_flows(ls.capture(td))
            df = df[df["SrcIP"] == IP] if len(df) else df
            if len(df):
                df = df.assign(Label="Benign", Run=run)
                df.to_csv(OUT, mode="a", header=not os.path.exists(OUT), index=False)
                total += len(df)
        proc.terminate()
        subprocess.call(["pkill", "-f", "zt_hard_" + typ], stdout=DEVNULL, stderr=DEVNULL)
        if typ == "noisy":
            tc(pid, "del")
        time.sleep(COOL)
        print(f"  {run}: flows recorded {total}", flush=True)
    print("done. flows appended to", OUT)


if __name__ == "__main__":
    main()
