"""Task 6 (full N1) collection, VM. Records normal and attack sessions under clean and moderate network.
No trust engine runs and nothing is blocked. Rules: n1_prereg.md (written before any run).
Needs: controller (tab 1), Mininet with the web server on h2 (tab 2), scorer STOPPED, backup.bin in the repo folder.
Usage:  sudo ~/score-env/bin/python n1_collect.py smoke    (4 sessions, about 3 min, files n1_smoke_*.csv)
        sudo ~/score-env/bin/python n1_collect.py          (96 sessions, about 1 hour; run again to resume)"""
import os, random, socket, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import dpkt, joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls

WINDOWS, CAP, COOL = 10, 200, 6
NETEM = "delay 200ms 40ms loss 10%"
HOSTS = {"benign": ("h3", "10.0.0.3", "s1-eth3"), "attack": ("h1", "10.0.0.1", "s1-eth1")}
TYPES = {"web": ("benign", 12), "admin": ("benign", 4), "backup": ("benign", 4), "flash": ("benign", 4),
         "syn": ("attack", 6), "udp": ("attack", 6), "slowloris": ("attack", 6), "scan": ("attack", 6)}

GEN = {
"web": """import random, time, urllib.request
pages = ["", "zt_engine.py", "live_scorer.py", "latency_harness.py", "extract_flows.py"]
end = time.time() + 90
while time.time() < end:
    try: urllib.request.urlopen("http://10.0.0.2/" + random.choice(pages), timeout=5).read()
    except Exception: pass
    time.sleep(random.expovariate(1.0 / random.uniform(0.3, 2.0)))
""",
"admin": """import subprocess, time
end = time.time() + 90
while time.time() < end:
    subprocess.call(["nmap", "-n", "-sT", "-p", "22,80,443,8080,8443", "10.0.0.2"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
""",
"backup": """import subprocess, time
end = time.time() + 90
while time.time() < end:
    subprocess.call(["curl", "-s", "--limit-rate", "4M", "-m", "60", "-o", "/dev/null", "http://10.0.0.2/backup.bin"])
    time.sleep(0.5)
""",
"flash": """import threading, time, urllib.request
end = time.time() + 14
def w():
    while time.time() < end:
        try: urllib.request.urlopen("http://10.0.0.2/", timeout=5).read()
        except Exception: pass
ts = [threading.Thread(target=w) for _ in range(20)]
[t.start() for t in ts]; [t.join() for t in ts]
""",
"scan": """import subprocess, time
end = time.time() + 90
while time.time() < end:
    subprocess.call(["nmap", "-n", "-sS", "-p", "1-2000", "-T4", "10.0.0.2"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
""",
}
ATTACK = {
"syn": ["hping3", "-S", "--flood", "-p", "80", "10.0.0.2"],
"udp": ["hping3", "--udp", "--flood", "-p", "80", "10.0.0.2"],
"slowloris": ["slowhttptest", "-c", "200", "-H", "-i", "5", "-r", "50", "-t", "GET", "-u", "http://10.0.0.2/",
              "-x", "24", "-p", "3", "-l", "80", "-o", "/tmp/zt_n1_slow"],
}


def handshake_stats(path, ip_host):
    """Handshake time = server SYN-ACK -> first ACK or RST from the host (seen at the switch port)."""
    pending, rtts, seen, retr, tcp = {}, [], set(), 0, 0
    with open(path, "rb") as fh:
        for ts, buf in dpkt.pcap.Reader(fh):
            try:
                ip = dpkt.ethernet.Ethernet(buf).data
                t = ip.data
                if not isinstance(t, dpkt.tcp.TCP):
                    continue
                src, dst = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
                pay = max(ip.len - ip.hl * 4 - t.off * 4, 0)
            except Exception:
                continue
            if ip_host not in (src, dst):
                continue
            out = src == ip_host
            key = (t.sport, t.dport) if out else (t.dport, t.sport)
            tcp += 1
            repeat = False
            if pay > 0 or t.flags & 0x02:
                sig = (out, key, t.seq, t.flags & 0x12, pay > 0)
                repeat = sig in seen
                retr += repeat
                seen.add(sig)
            if not out and (t.flags & 0x12) == 0x12:
                pending[key] = None if repeat else ts      # a repeated SYN-ACK gives no clean time (Karn)
            elif out and key in pending and t.flags & 0x14:
                start = pending.pop(key)
                if start is not None:
                    rtts.append((ts - start) * 1000.0)
    jit = float(np.mean(np.abs(np.diff(rtts)))) if len(rtts) > 1 else np.nan
    return {"hs_n": len(rtts), "hs_rtt_ms": float(np.median(rtts)) if rtts else np.nan, "hs_jitter_ms": jit,
            "retrans": int(retr), "tcp_pkts": tcp}


def in_host(pid, *cmd):
    return subprocess.run(["mnexec", "-a", pid] + list(cmd), capture_output=True, text=True)


def score(bundle, df, calibrated):
    X = df[bundle["features"]].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    p = bundle["model"].set_params(n_jobs=1).predict_proba(X)[:, 1]
    cal = bundle.get("calibrator")
    return p, (cal.predict(p) if calibrated and cal is not None else p)


def even(df, n):
    return df if len(df) <= n else df.iloc[np.linspace(0, len(df) - 1, n).astype(int)]


def plan(smoke):
    if smoke:
        keys = [("web", "clean", 1), ("web", "moderate", 1), ("syn", "moderate", 1), ("scan", "moderate", 1)]
    else:
        keys = [(t, c, k) for c in ("clean", "moderate") for t, (_, n) in TYPES.items() for k in range(1, n + 1)]
        random.Random(0).shuffle(keys)
    return [{"session": f"{c}-{t}-{k:02d}", "cond": c, "type": t, "class": TYPES[t][0],
             "split": "cal" if k % 2 else "test", "order": i + 1} for i, (t, c, k) in enumerate(keys)]


def run_session(s, bundle, old, pids):
    host, ip, iface = HOSTS[s["class"]]
    pid = pids[host]
    in_host(pid, "tc", "qdisc", "del", "dev", host + "-eth0", "root")
    if s["cond"] == "moderate":
        in_host(pid, "tc", "qdisc", "add", "dev", host + "-eth0", "root", "netem", *NETEM.split())
    shown = in_host(pid, "tc", "qdisc", "show", "dev", host + "-eth0").stdout.strip().replace("\n", " | ")
    if (s["cond"] == "moderate") != ("netem" in shown):
        sys.exit("STOP: network setting not applied as planned: " + shown)
    typ = s["type"]
    if typ in GEN:
        script = f"/tmp/zt_n1_{typ}.py"
        open(script, "w").write(GEN[typ])
        cmd = ["python3", script]
    else:
        cmd = ["timeout", "-k", "2", "90"] + ATTACK[typ]
    flows, wins, total = [], [], 0
    t_start = time.time()
    proc = subprocess.Popen(["mnexec", "-a", pid] + cmd, stdout=DEVNULL, stderr=DEVNULL)
    try:
        for w in range(WINDOWS):
            with tempfile.TemporaryDirectory() as td:
                files = ls.capture(td)
                df = ls.read_flows(files)
                path = dict(files).get(iface)
                hs = handshake_stats(path, ip) if path else {"hs_n": 0, "hs_rtt_ms": np.nan, "hs_jitter_ms": np.nan, "retrans": 0, "tcp_pkts": 0}
            df = df[df["SrcIP"] == ip] if len(df) else df
            n = len(df)
            total += n
            wins.append({"session": s["session"], "window": w, "t": round(time.time(), 2), "n_flows": n, **hs})
            if n:
                df = even(df.sort_values("Time"), CAP).copy()
                df["p_raw"], df["p_cal"] = score(bundle, df, True)
                df["p_old"] = score(old, df, False)[0] if old else np.nan
                df["session"], df["window"] = s["session"], w
                flows.append(df)
    finally:
        proc.terminate()
        for name in ("zt_n1_", "hping3", "slowhttptest", "nmap", "curl"):
            subprocess.call(["pkill", "-f", name], stdout=DEVNULL, stderr=DEVNULL)
        in_host(pid, "tc", "qdisc", "del", "dev", host + "-eth0", "root")
    return flows, wins, {**s, "t_start": round(t_start, 2), "netem": shown, "flows_total": total}


def append(path, df):
    df.to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def main():
    smoke = "smoke" in sys.argv[1:]
    pre = "n1_smoke" if smoke else "n1"
    f_s, f_w, f_f = pre + "_sessions.csv", pre + "_windows.csv", pre + "_flows.csv"
    ls.WINDOW = 2
    if not os.path.exists("backup.bin"):
        sys.exit("STOP: backup.bin is missing in this folder.")
    pids = {h: H.host_pid(h) for h in ("h1", "h3")}
    for h in ("h1", "h3"):
        in_host(pids[h], "tc", "qdisc", "del", "dev", h + "-eth0", "root")
    if in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    H.send("UNBLOCK 10.0.0.1 harness", "UNLIMIT 10.0.0.1 harness", "UNBLOCK 10.0.0.3 harness", "UNLIMIT 10.0.0.3 harness")
    time.sleep(2)
    bundle = joblib.load("live_model.joblib")
    old = joblib.load("live_model_before_n1fix.joblib") if os.path.exists("live_model_before_n1fix.joblib") else None
    print("older model for the secondary table:", "found" if old else "NOT found", flush=True)
    todo = plan(smoke)
    if smoke:
        for f in (f_s, f_w, f_f):
            if os.path.exists(f):
                os.remove(f)
    done = set(pd.read_csv(f_s)["session"]) if os.path.exists(f_s) else set()
    todo = [s for s in todo if s["session"] not in done]
    print(len(todo), "sessions to record,", len(done), "already done", flush=True)
    for i, s in enumerate(todo, 1):
        flows, wins, row = run_session(s, bundle, old, pids)
        if flows:
            append(f_f, pd.concat(flows, ignore_index=True))
        append(f_w, pd.DataFrame(wins))
        append(f_s, pd.DataFrame([row]))                     # written last: marks the session complete
        W = pd.DataFrame(wins)
        print(f"[{i}/{len(todo)}] {s['session']:22s} flows {row['flows_total']:6d}  handshakes {int(W.hs_n.sum()):5d}"
              f"  hs_ms {W.hs_rtt_ms.median():7.1f}", flush=True)
        time.sleep(COOL)
    print("done. files:", f_s, f_w, f_f)


if __name__ == "__main__":
    main()
