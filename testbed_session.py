import argparse, json, os, signal, subprocess, time
from pathlib import Path
from mininet.net import Mininet
from mininet.node import OVSBridge
from mininet.link import TCLink
from mininet.log import setLogLevel

SERVER_IP = "10.0.0.10"
WWW = Path("/tmp/zt_www")
BENIGN_PY = '''import random, sys, time, urllib.request
dur, seed = float(sys.argv[1]), int(sys.argv[2]); random.seed(seed)
end = time.time() + dur
pages = ["index.html", "0.html", "1.html", "2.html", "3.html", "4.html", "big.bin"]
while time.time() < end:
    try: urllib.request.urlopen("http://10.0.0.10/" + random.choice(pages), timeout=5).read()
    except Exception: pass
    time.sleep(random.expovariate(1.0 / random.uniform(0.3, 2.0)))
'''

def attack_cmds(scenario, length):
    t = str(length)
    flood = ["timeout", "-k", "2", t, "ab", "-n", "10000000", "-c", "50", "-t", t, f"http://{SERVER_IP}/"]
    if scenario == "synflood":
        return {"a1": ["timeout", "-k", "2", t, "hping3", "-S", "-p", "80", "-i", "u2000", SERVER_IP]}
    if scenario == "httpflood":
        return {"a1": flood}
    if scenario == "ddos":
        return {"a1": flood, "a2": flood}
    if scenario == "portscan":
        loop = f"while true; do nmap -sS -p 1-2000 -T4 --max-retries 1 {SERVER_IP} >/dev/null 2>&1; done"
        return {"a1": ["timeout", "-k", "2", t, "bash", "-c", loop]}
    if scenario == "slowloris":
        return {"a1": ["timeout", "-k", "2", t, "slowhttptest", "-c", "300", "-H", "-i", "10", "-r", "100",
                       "-t", "GET", "-u", f"http://{SERVER_IP}/", "-l", t, "-p", "3"]}
    return {}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="benign", choices=["benign", "synflood", "httpflood", "ddos", "portscan", "slowloris"])
    ap.add_argument("--duration", type=int, default=60, help="total session length in seconds")
    ap.add_argument("--attack-start", type=int, default=15, help="seconds before the attack starts")
    ap.add_argument("--out", default="sessions/s001")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    WWW.mkdir(exist_ok=True)
    for i in range(5): (WWW / f"{i}.html").write_text("<html>page %d</html>" % i * 50)
    (WWW / "index.html").write_text("<html>home</html>")
    (WWW / "big.bin").write_bytes(os.urandom(200_000))
    gen = Path("/tmp/zt_benign.py"); gen.write_text(BENIGN_PY)

    setLogLevel("warning")
    net = Mininet(switch=OVSBridge, controller=None, link=TCLink, autoSetMacs=True)
    s1 = net.addSwitch("s1")
    server = net.addHost("server", ip=SERVER_IP + "/24")
    hosts = {"server": server}
    for i in range(1, 5): hosts[f"c{i}"] = net.addHost(f"c{i}", ip=f"10.0.0.{i}/24")
    for i in range(1, 3): hosts[f"a{i}"] = net.addHost(f"a{i}", ip=f"10.0.0.{100 + i}/24")
    for h in hosts.values(): net.addLink(h, s1)
    net.start()
    procs = []
    try:
        pcap = out / "server.pcap"
        procs.append(server.popen(["tcpdump", "-i", "server-eth0", "-U", "-s", "128", "-Z", "root", "-w", str(pcap)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        procs.append(server.popen(["python3", "-m", "http.server", "80", "--directory", str(WWW)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(2)
        t_start = time.time()
        for i in range(1, 5):
            procs.append(hosts[f"c{i}"].popen(["python3", str(gen), str(a.duration), str(100 + i)],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        windows = {}
        if a.scenario != "benign":
            length = a.duration - a.attack_start - 10
            time.sleep(a.attack_start)
            t_att = time.time()
            ap_procs = [hosts[n].popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        for n, cmd in attack_cmds(a.scenario, length).items()]
            for n in attack_cmds(a.scenario, length): windows[hosts[n].IP()] = [t_att, t_att + length]
            for p in ap_procs: p.wait()
        left = a.duration - (time.time() - t_start)
        if left > 0: time.sleep(left)
        meta = {"scenario": a.scenario, "duration_s": a.duration, "t_start": t_start, "t_end": time.time(),
                "server_ip": SERVER_IP, "benign_clients": [hosts[f"c{i}"].IP() for i in range(1, 5)],
                "attack_windows": windows, "pcap": str(pcap)}
        (out / "session.json").write_text(json.dumps(meta, indent=2))
        print("session finished:", json.dumps({k: meta[k] for k in ("scenario", "duration_s", "attack_windows")}))
    finally:
        for p in procs:
            try: p.send_signal(signal.SIGINT)
            except Exception: pass
        time.sleep(1)
        net.stop()
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid:
            for root, dirs, files in os.walk(out):
                for n in dirs + files: os.chown(os.path.join(root, n), int(uid), int(gid))
            os.chown(out, int(uid), int(gid))
    print("pcap size:", pcap.stat().st_size if pcap.exists() else "missing", "bytes ->", pcap)

if __name__ == "__main__":
    main()