"""Task 8, SDN side (E4, E5, E6, window length). Rules: task8_prereg.md.
Needs tab 1 (controller) and tab 2 (Mininet, web server on h2). Live scorer and bridge stopped.
    sudo ~/score-env/bin/python t8_run.py        (check first, then all runs; run again to resume)"""
import json, os, random, shutil, subprocess, sys, tempfile, threading, time
from subprocess import DEVNULL
import joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls
from zt_engine import TrustEngine

ATT, WIN, BEN, FLOWS = "t8_attacks.csv", "t8_windows.csv", "t8_benign.csv", "t8_flows.csv"
M, TIMEOUT, DUR, COOL = 1.1, 45, 40, 6
H1, H3 = "10.0.0.1", "10.0.0.3"
ATTACKS = {"syn_flood": ["timeout", "50", "hping3", "-S", "--flood", "-p", "80", "10.0.0.2"],
           "udp_flood": ["timeout", "50", "hping3", "--udp", "--flood", "-p", "80", "10.0.0.2"],
           "slowloris": ["timeout", "50", "slowhttptest", "-c", "200", "-H", "-i", "5", "-r", "50", "-t", "GET",
                         "-u", "http://10.0.0.2/", "-x", "24", "-p", "3", "-l", "48", "-o", "/tmp/zt_t8_slow"],
           "port_scan": ["timeout", "50", "nmap", "-n", "-sS", "-p", "1-2000", "-T4", "10.0.0.2"]}
CONDS = {"clean": "", "delay50": "delay 50ms", "delay100": "delay 100ms", "delay200": "delay 200ms",
         "jitter20": "delay 100ms 20ms", "jitter40": "delay 100ms 40ms",
         "loss1": "loss 1%", "loss5": "loss 5%", "loss10": "loss 10%"}
NOISY = "delay 300ms 60ms loss 20%"
WEB = """import random, sys, time, urllib.request
dur, seed = float(sys.argv[1]), int(sys.argv[2]); random.seed(seed); end = time.time() + dur
pages = ["", "zt_engine.py", "live_scorer.py", "latency_harness.py", "extract_flows.py"]
while time.time() < end:
    try: urllib.request.urlopen("http://10.0.0.2/" + random.choice(pages), timeout=5).read()
    except Exception: pass
    time.sleep(random.expovariate(1.0 / random.uniform(0.3, 2.0)))
"""
GEN = {"web": WEB, "noisy": WEB,
"flash": """import sys, threading, time, urllib.request
dur = float(sys.argv[1]); end = time.time() + min(20.0, dur)
def w():
    while time.time() < end:
        try: urllib.request.urlopen("http://10.0.0.2/", timeout=5).read()
        except Exception: pass
ts = [threading.Thread(target=w) for _ in range(20)]
[t.start() for t in ts]; [t.join() for t in ts]
time.sleep(max(0.0, dur - 20.0))
""",
"admin": """import subprocess, sys, time
end = time.time() + float(sys.argv[1])
while time.time() < end:
    subprocess.call(["nmap", "-n", "-sT", "-p", "22,80,443,8080,8443", "10.0.0.2"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
""",
"backup": """import subprocess, sys, time
end = time.time() + float(sys.argv[1])
while time.time() < end:
    subprocess.call(["curl", "-s", "--limit-rate", "4M", "-m", str(int(max(5, end - time.time()))), "-o", "/dev/null", "http://10.0.0.2/backup.bin"])
"""}


def in_host(pid, *cmd):
    return subprocess.run(["mnexec", "-a", pid] + list(cmd), capture_output=True, text=True)


def netem(pid, host, spec):
    in_host(pid, "tc", "qdisc", "del", "dev", host + "-eth0", "root")
    if spec:
        in_host(pid, "tc", "qdisc", "add", "dev", host + "-eth0", "root", "netem", *spec.split())
    shown = in_host(pid, "tc", "qdisc", "show", "dev", host + "-eth0").stdout
    if bool(spec) != ("netem" in shown):
        sys.exit("STOP: network setting not applied: " + shown)


def kill_tools():
    for name in ("hping3", "slowhttptest", "nmap", "zt_t8_", "curl"):
        subprocess.call(["pkill", "-f", name], stdout=DEVNULL, stderr=DEVNULL)


def fresh_capture(window):
    """New capture files for every attack run, so they do not grow without limit."""
    procs = [c["proc"] for c in ls._CAP.values()]
    ls.stop_capture()
    for p in procs:
        p.wait(timeout=10)
    ls._DIR = None
    ls.restart_windows()
    ls.WINDOW, ls.MARGIN = 0.3, 0.0
    with tempfile.TemporaryDirectory() as td:
        ls.capture(td)
    ls.WINDOW, ls.MARGIN = window, M
    ls.restart_windows()


def audit_times(t0):
    first = {}
    if os.path.exists(H.AUDIT):
        with open(H.AUDIT) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("ip") == H1 and r.get("t", 0) >= t0 and r.get("action") in ("RATELIMIT", "BLOCK"):
                    first.setdefault(r["action"], r["t"])
    return first


def append(path, rows):
    if len(rows):
        pd.DataFrame(rows).to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def attack_run(bundle, pid, job):
    W = job["window_s"]
    H.send(f"UNBLOCK {H1} t8", f"UNLIMIT {H1} t8")
    netem(pid, "h1", CONDS[job["cond"]])
    fresh_capture(W)
    engine = TrustEngine()
    phi = random.Random(job["id"]).uniform(0, W)
    state = {"proc": None, "t": None}

    def launch():
        state["t"] = time.time()
        state["proc"] = subprocess.Popen(["mnexec", "-a", pid] + ATTACKS[job["attack"]], stdout=DEVNULL, stderr=DEVNULL)

    wins = []

    def window():
        with tempfile.TemporaryDirectory() as td:
            files = ls.capture(td)
            end = ls._LAST_END
            df = ls.read_flows(files)
            ls.process_window(bundle, engine, df)
        done = time.time()
        st = ls.STATS.get(H1, {})
        wins.append({"id": job["id"], "win": len(wins) + 1, "end": round(end, 3), "done": round(done, 3),
                     "flows": len(df), "h1_flows": st.get("flows", 0), "h1_strong": st.get("strong", 0),
                     "h1_max_p": st.get("max_p", 0.0), "Te": st.get("Te", 1.0), "state": st.get("state", ""),
                     "load1": round(os.getloadavg()[0], 2)})
        return st.get("state", "")

    window()
    start = ls._LAST_END
    while start < time.time() + 0.3:
        start += W
    at = start + phi
    timer = threading.Timer(at - time.time(), launch)
    timer.start()
    try:
        while time.time() < at + TIMEOUT:
            if window() == "blocked":
                break
        time.sleep(0.6)                       # the controller reads its command file every 0.2 s
    finally:
        timer.cancel()
        kill_tools()
        if state["proc"]:
            state["proc"].terminate()
        netem(pid, "h1", "")
    t = state["t"]
    acts = audit_times(t) if t else {}
    after = [w for w in wins if t and w["end"] > t]
    hit = next((w for w in after if w["state"] in ("limited", "blocked")), None)
    blk = next((w for w in after if w["state"] == "blocked"), None)
    row = {**job, "t_attack": round(t or 0, 3), "phase": round(phi, 3),
           "decision_s": round(hit["done"] - t, 3) if hit else None,
           "limit_s": round(acts["RATELIMIT"] - t, 3) if "RATELIMIT" in acts else None,
           "block_s": round(acts["BLOCK"] - t, 3) if "BLOCK" in acts else None,
           "block_decision_s": round(blk["done"] - t, 3) if blk else None,
           "windows": len(wins)}
    H.send(f"UNBLOCK {H1} t8", f"UNLIMIT {H1} t8")
    time.sleep(COOL)
    return row, wins


def cut(path):
    c = {"path": path, "pos": 0, "head": None, "wait": []}
    ls._read_new(c)
    return c["head"], c["wait"]


def benign_run(bundle, pid, job, dur=DUR):
    netem(pid, "h3", NOISY if job["type"] == "noisy" else CONDS[job["cond"]])
    script = f"/tmp/zt_t8_{job['type']}.py"
    with open(script, "w") as f:
        f.write(GEN[job["type"]])
    tmp = tempfile.mkdtemp(prefix="zt_t8cap_")
    path = os.path.join(tmp, "h3.pcap")
    dump = subprocess.Popen(["tcpdump", "-n", "-U", "-s", "128", "-i", "s1-eth3", "-w", path], stdout=DEVNULL, stderr=DEVNULL)
    rows, flows = [], []
    try:
        time.sleep(1.0)
        start = time.time()
        gen = subprocess.Popen(["mnexec", "-a", pid, "python3", script, str(dur), str(job["run"])], stdout=DEVNULL, stderr=DEVNULL)
        time.sleep(dur + 1.5)
        gen.terminate()
        kill_tools()
        time.sleep(1.0)
        dump.terminate()
        dump.wait(timeout=15)
        head, recs = cut(path)
        for W in job["windows_list"]:
            engine = TrustEngine(send=False)
            row = {"id": job["id"], "type": job["type"], "cond": job["cond"], "run": job["run"], "window_s": W,
                   "flows": 0, "flows_p05": 0, "flows_p09": 0, "limited": False, "blocked": False,
                   "first_limit_win": None, "min_Te": 1.0}
            for i in range(int(np.ceil((dur + 2) / W))):
                t0 = start + i * W
                keep = [r for ts, r in recs if t0 <= ts < t0 + W][:ls.MAX_PKTS]
                df = pd.DataFrame()
                if keep:
                    wp = os.path.join(tmp, "w.pcap")
                    with open(wp, "wb") as fh:
                        fh.write(head + b"".join(keep))
                    df = ls.read_flows([("s1-eth3", wp)])
                if len(df):
                    p = ls.score(bundle, df)
                    row["flows"] += len(df)
                    row["flows_p05"] += int((p >= 0.5).sum())
                    row["flows_p09"] += int((p >= 0.9).sum())
                    keep_cols = ["SrcIP", "Time"] + [c for c in bundle["features"] if c not in ("SrcIP", "Time")]
                    flows.append(df[keep_cols].assign(p=np.round(p, 6), id=job["id"], window_s=W, window=i))
                ls.process_window(bundle, engine, df)
                st = ls.STATS[H3]
                row["min_Te"] = min(row["min_Te"], st["Te"])
                if st["state"] in ("limited", "blocked") and not row["limited"]:
                    row["limited"], row["first_limit_win"] = True, i
                if st["state"] == "blocked":
                    row["blocked"] = True
            rows.append(row)
    finally:
        if dump.poll() is None:
            dump.terminate()
        kill_tools()
        netem(pid, "h3", "")
        shutil.rmtree(tmp, ignore_errors=True)
    time.sleep(2)
    return rows, flows


def plan():
    a = [{"id": f"A-{atk}-w{W}-{r:02d}", "part": "A", "attack": atk, "cond": "clean", "window_s": W, "run": r}
         for atk in ATTACKS for W in (2, 1) for r in range(1, 21)]
    random.Random(1).shuffle(a)
    b = [{"id": f"B-{t}-{r:02d}", "part": "B", "type": t, "cond": "clean", "run": r, "windows_list": [2, 1]}
         for t in ("web", "flash", "admin", "backup", "noisy") for r in range(1, 11)]
    random.Random(2).shuffle(b)
    c = [{"id": f"C-{atk}-{cond}-{r:02d}", "part": "C", "attack": atk, "cond": cond, "window_s": 2, "run": r}
         for atk in ("syn_flood", "slowloris") for cond in CONDS for r in range(1, 11)]
    c += [{"id": f"D-{t}-{cond}-{r:02d}", "part": "D", "type": t, "cond": cond, "run": r, "windows_list": [2]}
          for t in ("web", "flash") for cond in CONDS if cond != "clean" for r in range(1, 6)]
    random.Random(3).shuffle(c)
    return a + b + c


def check(bundle, pids):
    print("CHECK (about 2 minutes)", flush=True)
    if not os.path.exists("backup.bin"):
        sys.exit("STOP: backup.bin is missing in this folder.")
    free = shutil.disk_usage(".").free / 1e9
    if free < 5:
        sys.exit(f"STOP: only {free:.1f} GB free.")
    if in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    ok = True
    row, _ = attack_run(bundle, pids["h1"], {"id": "check-syn", "attack": "syn_flood", "cond": "clean", "window_s": 2})
    print(f"  syn flood: blocked after {row['block_s']} s", flush=True)
    ok &= row["block_s"] is not None
    rows, _ = benign_run(bundle, pids["h3"], {"id": "check-web", "type": "web", "cond": "delay100", "run": 1,
                                              "windows_list": [2, 1]}, dur=12)
    for r in rows:
        print(f"  web traffic, {r['window_s']} s windows: flows {r['flows']}", flush=True)
        ok &= r["flows"] > 0
    print("CHECK PASSED" if ok else "CHECK FAILED", flush=True)
    return ok


def main():
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():
        netem(pid, h, "")
    bundle = joblib.load("live_model.joblib")
    kill_tools()
    if not check(bundle, pids):
        sys.exit("STOP: check failed, the long run is not started. Send a photo.")
    done = set()
    for f in (ATT, BEN):
        if os.path.exists(f):
            done |= set(pd.read_csv(f)["id"])
    todo = [j for j in plan() if j["id"] not in done]
    print(f"{len(todo)} runs to do, {len(done)} already done", flush=True)
    try:
        for i, job in enumerate(todo, 1):
            if job["part"] in ("A", "C"):
                row, wins = attack_run(bundle, pids["h1"], job)
                append(WIN, wins)
                append(ATT, [row])            # run row written last (resume)
                print(f"[{i}/{len(todo)}] {job['id']:30s} block {row['block_s']} s", flush=True)
            else:
                rows, flows = benign_run(bundle, pids["h3"], job)
                if flows:
                    append(FLOWS, pd.concat(flows, ignore_index=True))
                append(BEN, [dict(r) for r in rows])
                print(f"[{i}/{len(todo)}] {job['id']:30s} flows {rows[0]['flows']:6d}  "
                      + "  ".join(f"{r['window_s']}s:{'BLOCK' if r['blocked'] else 'limit' if r['limited'] else 'ok'}" for r in rows), flush=True)
    finally:
        procs = [c["proc"] for c in ls._CAP.values()]
        ls.stop_capture()
        kill_tools()
        for h in ("h1", "h3"):
            netem(pids[h], h, "")
        H.send(f"UNBLOCK {H1} t8", f"UNLIMIT {H1} t8")
    print("done. files:", ATT, WIN, BEN, FLOWS)


if __name__ == "__main__":
    main()
