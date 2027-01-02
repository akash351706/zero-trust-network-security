"""Item 10 recording (VM). Rules: t10_prereg.md. Passive: no trust engine runs, nothing is blocked.
Needs tabs 1 and 2 running (controller, Mininet with the web server on h2). Live scorer and bridge STOPPED.
    sudo ~/score-env/bin/python t10_collect.py      (check first, then 126 sessions, about 2 and a quarter hours; run again to resume)"""
import gzip, os, random, shutil, subprocess, sys, time
from subprocess import DEVNULL
import joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import n1_collect as C
from n12_collect import fresh_capture

NET = {"good": None, "moderate": "delay 200ms 40ms loss 10%"}
REPEATS = 5
HABITS = ("beacon", "retry", "health", "reset")
LIGHT_ATTACKS = ("burst", "slowscan")
RECOVERY = ("syn", "udp", "slowloris")
SINK_PORT = 5140

NORMAL = '''import random, socket, struct, threading, time, urllib.request
GAP = %(gap)s
pages = ["", "zt_engine.py", "live_scorer.py", "latency_harness.py", "extract_flows.py"]
end = time.time() + 120
def web():
    while time.time() < end:
        try: urllib.request.urlopen("http://10.0.0.2/" + random.choice(pages), timeout=5).read()
        except Exception: pass
        time.sleep(random.uniform(0.3, 1.5))
def odd():
    try:
%(body)s
    except Exception: pass
threading.Thread(target=web, daemon=True).start()
while time.time() < end:
    time.sleep(random.uniform(0.5 * GAP, 1.5 * GAP))
    threading.Thread(target=odd, daemon=True).start()
'''
BODY = {
    "beacon": '''        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"status ok " * 6, ("10.0.0.2", %d)); s.close()''' % SINK_PORT,
    "retry": '''        s = socket.socket(); s.settimeout(3)
        s.connect_ex(("10.0.0.2", 8080)); s.close()''',
    "health": '''        s = socket.create_connection(("10.0.0.2", 80), timeout=3); s.close()''',
    "hidden": '''        s = socket.socket(); s.settimeout(3)
        s.connect_ex(("10.0.0.2", random.randint(20, 1000))); s.close()''',
    "reset": '''        s = socket.create_connection(("10.0.0.2", 80), timeout=3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); s.close()''',
}
LIGHT = {
    "burst": '''import subprocess, time
end = time.time() + 120
while time.time() < end:
    subprocess.call(["timeout", "1", "hping3", "-S", "-i", "u1000", "-p", "80", "10.0.0.2"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(7)
''',
    "slowscan": '''import socket, time
end, port = time.time() + 120, 20
while time.time() < end:
    s = socket.socket(); s.settimeout(1)
    s.connect_ex(("10.0.0.2", port)); s.close()
    port += 1
    time.sleep(1)
''',
}
ATTACK_CMD = {
    "syn": ["timeout", "SECS", "hping3", "-S", "-i", "u1000", "-p", "80", "10.0.0.2"],
    "udp": ["timeout", "SECS", "hping3", "--udp", "-i", "u1000", "-p", "80", "10.0.0.2"],
    "slowloris": ["timeout", "SECS", "slowhttptest", "-c", "200", "-H", "-i", "5", "-r", "50", "-t", "GET",
                  "-u", "http://10.0.0.2/", "-x", "24", "-p", "3", "-l", "SECS", "-o", "/tmp/zt_t10_slow"],
}
PHASE = '''import random, subprocess, time, urllib.request
QUIET, SECS, mark = %(quiet)d, %(secs)d, "%(mark)s"
time.sleep(QUIET)
open(mark, "w").write("%%.3f\\n" %% time.time())
cmd = [str(SECS) if x == "SECS" else x for x in %(cmd)r]
subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
open(mark, "a").write("%%.3f\\n" %% time.time())
end = time.time() + 400
while time.time() < end:
    try: urllib.request.urlopen("http://10.0.0.2/", timeout=5).read()
    except Exception: pass
    time.sleep(random.uniform(0.3, 1.5))
'''
SINK = '''import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", %d))
while True: s.recvfrom(2048)
''' % SINK_PORT


def run(s, bundle, pids):
    """One session with C.run_session, after giving it this session's traffic, length and network."""
    kind, typ = s["part"], s["type"]
    mark = f"/tmp/zt_t10_mark_{s['session']}"
    if kind == "normal":
        gap = {"light": 5.0, "heavy": 1.0}[s["level"]]
        script, cls = NORMAL % {"gap": gap, "body": BODY[typ]}, "benign"
    elif kind == "light_attack":
        script, cls = LIGHT[typ], "attack"
    elif kind == "hidden_attack":                     # port probes mixed into ordinary web requests, from h1
        gap = {"light": 5.0, "heavy": 1.0}[s["level"]]
        script, cls = NORMAL % {"gap": gap, "body": BODY["hidden"]}, "attack"
    else:
        script, cls = PHASE % {"quiet": s["quiet"], "secs": s["secs"], "mark": mark, "cmd": ATTACK_CMD[typ]}, "attack"
    C.GEN = {typ: script}
    C.TYPES = {typ: (cls, 1)}
    C.WINDOWS = s["windows"]
    net = NET[s["net"]]
    C.NETEM = net or C.NETEM
    if os.path.exists(mark):
        os.remove(mark)
    fresh_capture()
    t = time.time()
    flows, wins, row = C.run_session({**s, "class": cls, "cond": "moderate" if net else "clean"}, bundle, None, pids)
    row["cond"], row["seconds"] = s["net"], round(time.time() - t, 1)
    if kind == "recovery":
        marks = open(mark).read().split() if os.path.exists(mark) else []
        row["attack_start"] = float(marks[0]) if marks else None
        row["attack_end"] = float(marks[1]) if len(marks) > 1 else None
    return flows, wins, row


def plan():
    jobs = []
    for net in NET:
        for k in range(1, REPEATS + 1):
            for typ in HABITS:
                for level in ("light", "heavy"):
                    jobs.append({"session": f"{net}-{typ}-{level}-{k}", "part": "normal", "type": typ,
                                 "level": level, "net": net, "windows": 20})
            for typ in LIGHT_ATTACKS:
                jobs.append({"session": f"{net}-{typ}-{k}", "part": "light_attack", "type": typ,
                             "level": "light", "net": net, "windows": 20})
            for level in ("light", "heavy"):
                jobs.append({"session": f"{net}-hidden-{level}-{k}", "part": "hidden_attack", "type": "hidden",
                             "level": level, "net": net, "windows": 20})
    random.Random(10).shuffle(jobs)
    for k in (1, 2):
        for typ in RECOVERY:
            jobs.append({"session": f"recovery-{typ}-{k}", "part": "recovery", "type": typ, "level": "long",
                         "net": "good", "windows": 150, "quiet": 10, "secs": 150})
    for i, job in enumerate(jobs, 1):
        job["order"] = i
    return jobs


def record(todo, pre, bundle, pids):
    f_s, f_w, f_f = pre + "_sessions.csv", pre + "_windows.csv", pre + "_flows.csv"
    done = set(pd.read_csv(f_s)["session"]) if os.path.exists(f_s) else set()
    for f in (f_w, f_f):                                   # drop rows of a session that was interrupted
        if os.path.exists(f):
            d = pd.read_csv(f, low_memory=False)
            if (~d["session"].isin(done)).any():
                d[d["session"].isin(done)].to_csv(f, index=False)
    todo = [s for s in todo if s["session"] not in done]
    print(len(todo), "sessions to record,", len(done), "already done", flush=True)
    ok = True
    for i, s in enumerate(todo, 1):
        flows, wins, row = run(s, bundle, pids)
        if flows:
            d = pd.concat(flows, ignore_index=True)
            d["session"] = s["session"]
            C.append(f_f, d)
        C.append(f_w, pd.DataFrame(wins))
        row = {k: row.get(k) for k in ("session", "part", "type", "level", "net", "windows", "order",
                                       "t_start", "netem", "flows_total", "seconds", "attack_start", "attack_end")}
        C.append(f_s, pd.DataFrame([row]))                 # written last: marks the session complete
        print(f"[{i}/{len(todo)}] {s['session']:28s} flows {row['flows_total']:7d}  {row['seconds']:.0f}s", flush=True)
        ok &= len(wins) == s["windows"] and row["flows_total"] > 0
        if s["part"] == "recovery":
            ok &= bool(row["attack_start"]) and bool(row["attack_end"])
        time.sleep(C.COOL)
    return ok


def main():
    free = shutil.disk_usage("/tmp").free / 1e9
    print(f"free disk space: {free:.1f} GB", flush=True)
    if free < 4:
        sys.exit("STOP: less than 4 GB free. Send a photo.")
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h in ("h1", "h3"):
        C.in_host(pids[h], "tc", "qdisc", "del", "dev", h + "-eth0", "root")
    if C.in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    H.send("UNBLOCK 10.0.0.1 harness", "UNLIMIT 10.0.0.1 harness", "UNBLOCK 10.0.0.3 harness", "UNLIMIT 10.0.0.3 harness")
    time.sleep(2)
    open("/tmp/zt_t10_sink.py", "w").write(SINK)
    sink = subprocess.Popen(["mnexec", "-a", pids["h2"], "python3", "/tmp/zt_t10_sink.py"], stdout=DEVNULL, stderr=DEVNULL)
    bundle = joblib.load("live_model.joblib")
    try:
        if not os.path.exists("t10_sessions.csv"):
            for f in ("t10_check_sessions.csv", "t10_check_windows.csv", "t10_check_flows.csv"):
                if os.path.exists(f):
                    os.remove(f)
            chk = [{"session": "check-beacon", "part": "normal", "type": "beacon", "level": "heavy", "net": "good", "windows": 6},
                   {"session": "check-reset", "part": "normal", "type": "reset", "level": "heavy", "net": "moderate", "windows": 6},
                   {"session": "check-recovery", "part": "recovery", "type": "udp", "level": "long", "net": "good",
                    "windows": 15, "quiet": 5, "secs": 10}]
            if not record(chk, "t10_check", bundle, pids):
                sys.exit("CHECK FAILED. Send a photo.")
            print("CHECK PASSED", flush=True)
        record(plan(), "t10", bundle, pids)
    finally:
        sink.terminate()
        subprocess.call(["pkill", "-f", "zt_t10_sink"], stdout=DEVNULL, stderr=DEVNULL)
        ls.stop_capture()
    with open("t10_flows.csv", "rb") as a, gzip.open("t10_flows.csv.gz", "wb") as b:
        shutil.copyfileobj(a, b)
    if os.path.isdir("/media/sf_ztshare"):
        for f in ("t10_sessions.csv", "t10_windows.csv", "t10_flows.csv.gz"):
            shutil.copy(f, "/media/sf_ztshare/")
        print("copied 3 files to the shared folder")
    print("ALL DONE")


if __name__ == "__main__":
    main()
