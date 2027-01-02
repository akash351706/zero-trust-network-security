"""Comparison with Suricata. Rules: suri_prereg.md.
Needs tab 1 (controller) and tab 2 (Mininet, web server on h2). Live scorer and bridge stopped.
    sudo ~/score-env/bin/python suri_run.py        (check first, then all runs; run again to resume)"""
import datetime, json, os, random, re, shutil, subprocess, sys, tempfile, threading, time
from subprocess import DEVNULL
import joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls
import t8_run as T
import t8b_run as B
import speed_run as S
import fast_scorer as F

ANY = "any" in sys.argv[1:]          # suri_prereg_any.md: EXTERNAL_NET any
PRE = "suri_any_" if ANY else "suri_"
ATT, BEN, ALERTS = PRE + "attacks.csv", PRE + "benign.csv", PRE + "alerts.csv"
CAL = "suri_thresholds.json"         # same rate-rule limits in both variants
DIR = "/tmp/zt_suri_any" if ANY else "/tmp/zt_suri"
FAST = os.path.join(DIR, "log", "fast.log")
ATTACK_S, GAP, TICK = 20, 12, os.sysconf("SC_CLK_TCK")
LINE = re.compile(r"^(\S+)\s+\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\].*?\[Priority: (\d+)\] \{\S+\} (\d+\.\d+\.\d+\.\d+)")


class Tail(threading.Thread):
    """Reads fast.log while Suricata writes it, and notes when each alert line appeared."""
    def __init__(self):
        super().__init__(daemon=True)
        self.rows, self.pos = [], 0

    def run(self):
        while True:
            try:
                with open(FAST, errors="replace") as f:
                    f.seek(self.pos)
                    while True:
                        line = f.readline()
                        if not line.endswith("\n"):
                            break
                        self.pos = f.tell()
                        m = LINE.match(line)
                        if m:
                            ts = datetime.datetime.strptime(m[1], "%m/%d/%Y-%H:%M:%S.%f").timestamp()
                            self.rows.append({"pkt": ts, "seen": time.time(), "sid": int(m[2]), "sig": m[3],
                                              "sev": int(m[4]), "src": m[5]})
            except OSError:
                pass
            time.sleep(0.05)

    def between(self, t0, t1, src):
        return [r for r in list(self.rows) if t0 <= r["pkt"] <= t1 and r["src"] == src]


def usage(pids):
    cpu, rss = 0.0, 0.0
    for p in pids:
        try:
            with open(f"/proc/{p}/stat") as f:
                v = f.read().rsplit(")", 1)[1].split()
            cpu += (int(v[11]) + int(v[12])) / TICK
            with open(f"/proc/{p}/status") as f:
                rss += next((int(x.split()[1]) for x in f if x.startswith("VmRSS")), 0) / 1024
        except OSError:
            pass
    return cpu, rss


def controller_pids():
    r = subprocess.run(["pgrep", "-f", "os_ken.cmd.manager"], capture_output=True, text=True)
    return r.stdout.split()


def pids_now(suri):
    return {"ours": [os.getpid()] + [c["proc"].pid for c in ls._CAP.values()], "suri": [suri.pid],
            "ctrl": controller_pids()}


class Meter:
    def __init__(self, suri):
        self.suri = suri

    def start(self):
        self.t, self.p = time.time(), pids_now(self.suri)
        self.c = {k: usage(v)[0] for k, v in self.p.items()}

    def stop(self):
        wall, out = time.time() - self.t, {}
        for k, v in self.p.items():
            cpu, rss = usage(v)
            out[f"cpu_{k}_pct"], out[f"rss_{k}_mb"] = round(100 * (cpu - self.c[k]) / wall, 1), round(rss, 1)
        return out


def syn_udp_peaks(pid, job):
    """Highest SYN count from h3 in 1 s and 10 s, and UDP count in 1 s, in one normal session."""
    T.netem(pid, "h3", T.NOISY if job["type"] == "noisy" else "")
    script = f"/tmp/zt_speed_{job['type']}.py"
    with open(script, "w") as f:
        f.write(T.GEN[job["type"]])
    path = os.path.join(DIR, "cal.pcap")
    dump = subprocess.Popen(["tcpdump", "-Z", "root", "-n", "-U", "-s", "96", "-i", "s1-eth3", "-w", path],
                            stdout=DEVNULL, stderr=DEVNULL)
    try:
        time.sleep(1.0)
        gen = subprocess.Popen(["mnexec", "-a", pid, "python3", script, str(T.DUR), str(100 + job["run"])],
                               stdout=DEVNULL, stderr=DEVNULL)
        time.sleep(T.DUR + 1.5)
        gen.terminate()
        T.kill_tools()
        time.sleep(1.0)
    finally:
        dump.terminate()
        dump.wait(timeout=15)
        T.netem(pid, "h3", "")

    def peak(expr, span):
        out = subprocess.run(["tcpdump", "-n", "-tt", "-r", path, expr], capture_output=True, text=True).stdout
        t = np.array([float(x.split()[0]) for x in out.splitlines() if x[:1].isdigit()])
        return int(max((np.searchsorted(t, a + span) - i for i, a in enumerate(t)), default=0))

    syn = "src host 10.0.0.3 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
    return {"type": job["type"], "syn1": peak(syn, 1.0), "syn10": peak(syn, 10.0),
            "udp1": peak("src host 10.0.0.3 and udp", 1.0)}


def thresholds(pid):
    if os.path.exists(CAL):
        with open(CAL) as f:
            return json.load(f)
    rows = []
    for i, t in enumerate(("web", "flash", "admin", "backup", "noisy"), 101):
        rows.append(syn_udp_peaks(pid, {"type": t, "run": i}))
        print("  calibration", rows[-1], flush=True)
    lim = {k: max(100, 2 * max(r[k] for r in rows)) for k in ("syn1", "syn10", "udp1")}
    out = {"limits": lim, "sessions": rows}
    with open(CAL, "w") as f:
        json.dump(out, f, indent=1)
    return out


def start_suricata(lim):
    rules = os.path.join(DIR, "local.rules")
    syn = 'alert tcp any any -> $HOME_NET any (msg:"ZT SYN rate {s} s"; flags:S,12; threshold:type both, track by_src, ' \
          'count {n}, seconds {s}; classtype:attempted-dos; sid:{sid}; rev:1;)\n'
    with open(rules, "w") as f:
        f.write(syn.format(n=lim["syn1"], s=1, sid=9000001) + syn.format(n=lim["syn10"], s=10, sid=9000002))
        f.write('alert udp any any -> $HOME_NET any (msg:"ZT UDP rate 1 s"; threshold:type both, track by_src, '
                f'count {lim["udp1"]}, seconds 1; classtype:attempted-dos; sid:9000003; rev:1;)\n')
    log = os.path.join(DIR, "log")
    shutil.rmtree(log, ignore_errors=True)
    os.makedirs(log)
    out = open(os.path.join(DIR, "stdout.log"), "w")
    extra = ["--set", "vars.address-groups.EXTERNAL_NET=any"] if ANY else []
    p = subprocess.Popen(["suricata", "-c", "/etc/suricata/suricata.yaml", "-i", "s1-eth1", "-i", "s1-eth3",
                          "--set", "default-rule-path=/var/lib/suricata/rules", "-k", "none", "-s", rules, "-l", log, "--set", "outputs.1.eve-log.enabled=no"] + extra,
                         stdout=out, stderr=subprocess.STDOUT)
    print("  starting Suricata (can take 1-2 minutes)", flush=True)
    text = ""
    for _ in range(600):
        time.sleep(1)
        text = ""
        for fn in (os.path.join(DIR, "stdout.log"), os.path.join(log, "suricata.log")):
            if os.path.exists(fn):
                with open(fn, errors="replace") as f:
                    text += f.read()
        if "ngine started" in text or p.poll() is not None:
            break
    n = re.findall(r"(\d+) rules successfully loaded, (\d+) rules failed", text)
    if p.poll() is not None or "ngine started" not in text:
        sys.exit("STOP: Suricata did not start. Send a photo.\n" + text[-1500:])
    if not n or int(n[-1][0]) < 1000:
        p.terminate()
        sys.exit(f"STOP: rules not loaded ({n}). Run:  sudo suricata-update   then send a photo.")
    print(f"  Suricata running: {n[-1][0]} rules loaded, {n[-1][1]} failed", flush=True)
    ver = subprocess.run(["suricata", "-V"], capture_output=True, text=True).stdout.strip()
    return p, {"version": ver, "rules_loaded": int(n[-1][0]), "rules_failed": int(n[-1][1])}


def keep_alerts(jid, rows):
    T.append(ALERTS, [{"id": jid, **r} for r in rows[:200]])


def attack(bundle, pid, job, tail, meter):
    S.use("fast")
    W = F.WINDOW
    T.fresh_capture(W)
    engine = T.TrustEngine(send=False)
    state = {"proc": None, "t": None}

    def launch():
        state["t"] = time.time()
        state["proc"] = subprocess.Popen(["mnexec", "-a", pid] + T.ATTACKS[job["attack"]], stdout=DEVNULL, stderr=DEVNULL)

    wins = []

    def window():
        with tempfile.TemporaryDirectory() as td:
            df = ls.read_flows(ls.capture(td))
            ls.process_window(bundle, engine, df)
        st = ls.STATS.get(T.H1, {})
        wins.append({"done": time.time(), "p": st.get("max_p", 0.0), "state": st.get("state", "")})

    window()
    start = ls._LAST_END
    while start < time.time() + 0.3:
        start += W
    at = start + random.Random(job["id"]).uniform(0, W)
    timer = threading.Timer(at - time.time(), launch)
    meter.start()
    timer.start()
    try:
        while time.time() < at + ATTACK_S:
            window()
        use = meter.stop()
    finally:
        timer.cancel()
        T.kill_tools()
        if state["proc"]:
            state["proc"].terminate()
    t = state["t"]
    time.sleep(2)
    al = tail.between(t, t + ATTACK_S + 1, T.H1)
    keep_alerts(job["id"], al)

    def first(cond):
        return next((round(w["done"] - t, 3) for w in wins if w["done"] > t and cond(w)), None)

    row = {**job, "t_attack": round(t, 3), "flag_s": first(lambda w: w["p"] >= 0.5),
           "limit_s": first(lambda w: w["state"] in ("limited", "blocked")),
           "block_s": first(lambda w: w["state"] == "blocked"), **use}
    for name, ok in (("et", lambda r: r["sid"] < 9000000 and r["sev"] <= 2),
                     ("rate", lambda r: r["sid"] >= 9000000)):
        hit = [r for r in al if ok(r)]
        row[name + "_seen_s"] = round(min(r["seen"] for r in hit) - t, 3) if hit else None
        row[name + "_pkt_s"] = round(min(r["pkt"] for r in hit) - t, 3) if hit else None
    row["alerts_any"] = len(al)
    F.restore()
    time.sleep(GAP)
    return row


def normal(bundle, pid, job, tail, meter):
    meter.start()
    t0 = time.time()
    rows = S.benign(bundle, pid, job)
    t1 = time.time()
    use = meter.stop()
    time.sleep(2)
    al = tail.between(t0, t1, T.H3)
    keep_alerts(job["id"], al)
    ours = next(r for r in rows if r["cfg"] == "fast")
    return {"id": job["id"], "type": job["type"], "run": job["run"], "flows": ours["flows"],
            "limited": ours["limited"], "blocked": ours["blocked"], "min_Te": ours["min_Te"],
            "et_sev12": sum(r["sid"] < 9000000 and r["sev"] <= 2 for r in al),
            "rate": sum(r["sid"] >= 9000000 for r in al), "alerts_any": len(al),
            "sids": " ".join(sorted({str(r["sid"]) for r in al})), **{"wall_" + k: v for k, v in use.items()}}


def plan():
    a = [{"id": f"U-{atk}-{r:02d}", "attack": atk, "run": r} for atk in T.ATTACKS for r in range(1, 11)]
    random.Random(6).shuffle(a)
    b = [{"id": f"UB-{t}-{r:02d}", "type": t, "run": r}
         for t in ("web", "flash", "admin", "backup", "noisy") for r in range(1, 11)]
    random.Random(7).shuffle(b)
    return a, b


def main():
    if not shutil.which("suricata"):
        sys.exit("STOP: Suricata is not installed. Run:  sudo apt-get install -y suricata")
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():
        T.netem(pid, h, "")
    bundle = joblib.load("live_model.joblib")
    T.kill_tools()
    if not os.path.exists("backup.bin"):
        sys.exit("STOP: backup.bin is missing in this folder.")
    if T.in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    H.send(f"UNBLOCK {T.H1} t8", f"UNLIMIT {T.H1} t8")
    os.makedirs(DIR, exist_ok=True)
    if ANY and not os.path.exists(CAL):
        sys.exit("STOP: suri_thresholds.json from the first run is missing.")
    suri = None
    try:
        print("STEP 1: limits for the rate rules, from normal traffic (about 4 minutes)", flush=True)
        cal = thresholds(pids["h3"])
        print("  limits:", cal["limits"], flush=True)
        suri, loaded = start_suricata(cal["limits"])
        tail = Tail()
        tail.start()
        meter = Meter(suri)
        print("STEP 2: check", flush=True)
        row = attack(bundle, pids["h1"], {"id": "check", "attack": "syn_flood", "run": 0}, tail, meter)
        print(f"  syn flood: ours block {row['block_s']} s, Suricata rate rule {row['rate_seen_s']} s, "
              f"ET {row['et_seen_s']} s", flush=True)
        if row["block_s"] is None or row["rate_seen_s"] is None:
            sys.exit("STOP: check failed, the long run is not started. Send a photo.")
        with open(os.path.join(DIR, "info.json"), "w") as f:
            json.dump({**loaded, "cpus": os.cpu_count(), "limits": cal["limits"]}, f)
        shutil.copy(os.path.join(DIR, "info.json"), PRE + "info.json")
        print("CHECK PASSED", flush=True)
        attacks, normals = plan()
        done = set(pd.read_csv(ATT)["id"]) if os.path.exists(ATT) else set()
        todo = [j for j in attacks if j["id"] not in done]
        print(f"STEP 3: {len(todo)} attack runs", flush=True)
        for i, job in enumerate(todo, 1):
            B.wait_idle()
            row = attack(bundle, pids["h1"], job, tail, meter)
            T.append(ATT, [row])
            print(f"[{i}/{len(todo)}] {job['id']:20s} ours {row['block_s']}  rate {row['rate_seen_s']}  ET {row['et_seen_s']}",
                  flush=True)
        done = set(pd.read_csv(BEN)["id"]) if os.path.exists(BEN) else set()
        todo = [j for j in normals if j["id"] not in done]
        print(f"STEP 4: {len(todo)} normal sessions", flush=True)
        for i, job in enumerate(todo, 1):
            row = normal(bundle, pids["h3"], job, tail, meter)
            T.append(BEN, [row])
            print(f"[{i}/{len(todo)}] {job['id']:18s} ours {'BLOCK' if row['blocked'] else 'limit' if row['limited'] else 'ok'}"
                  f"  rate {row['rate']}  ET {row['et_sev12']}", flush=True)
    finally:
        ls.stop_capture()
        F.restore()
        T.kill_tools()
        T.netem(pids["h3"], "h3", "")
        if suri and suri.poll() is None:
            suri.terminate()
            try:
                suri.wait(timeout=60)
            except subprocess.TimeoutExpired:
                suri.kill()
            stats = os.path.join(DIR, "log", "stats.log")
            if os.path.exists(stats):
                with open(stats, errors="replace") as f:
                    last = [x for x in f if x.startswith("capture.")][-4:]
                with open(PRE + "capture_stats.txt", "a") as f:
                    f.writelines(last)
    print("ALL DONE. files:", ATT, BEN, ALERTS, CAL)


if __name__ == "__main__":
    main()
