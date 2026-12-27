"""Live scorer: capture packets -> flows -> model -> trust engine -> controller commands.
Run in the VM (tcpdump needs root), in the repo folder:
    sudo ~/score-env/bin/python live_scorer.py
Every WINDOW seconds it captures the traffic that each host sends into the switch,
scores every flow with live_model.joblib, and feeds the scores to the TrustEngine,
which writes RATELIMIT / BLOCK / UNBLOCK lines to /tmp/zt_cmds.txt."""
import os, subprocess, tempfile, time
from subprocess import DEVNULL
import joblib
import numpy as np
import pandas as pd
from extract_flows import flows_from_pcap
from zt_engine import TrustEngine

IFACES = {"s1-eth1": "10.0.0.1", "s1-eth2": "10.0.0.2", "s1-eth3": "10.0.0.3"}
WINDOW = 2          # seconds per capture window
MAX_PKTS = 5000     # packet cap per interface per window (keeps floods manageable)
MAX_FEED = 50       # confident flows per source fed to the engine per window
SERVERS = {"10.0.0.2"}   # protected servers: only flows sent TO a server are scored
MIN_P = 0.5         # scores below this are ignored (not evidence of an attack)
STATS = {}          # latest per-source numbers from process_window (used by latency_harness.py)


def capture(tmpdir):
    procs = []
    for ifc in IFACES:
        path = os.path.join(tmpdir, ifc + ".pcap")
        cmd = ["timeout", "-k", "1", "-s", "INT", str(WINDOW), "tcpdump", "-n", "-U", "--immediate-mode", "-s", "128",
               "-c", str(MAX_PKTS), "-i", ifc, "-w", path]
        procs.append((ifc, path, subprocess.Popen(cmd, stdout=DEVNULL, stderr=DEVNULL)))
    for _, _, p in procs:
        p.wait()
    return [(i, p) for i, p, _ in procs if os.path.exists(p) and os.path.getsize(p) > 24]


def read_flows(files):
    """Keep only flows started by the host that owns the interface, toward a server."""
    rows = []
    for ifc, path in files:
        for f in flows_from_pcap(path):
            if f["SrcIP"] == IFACES[ifc] and f["DstIP"] in SERVERS:
                rows.append(f)
    return pd.DataFrame(rows)


def score(bundle, df):
    X = df[bundle["features"]].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    p = bundle["model"].set_params(n_jobs=1).predict_proba(X)[:, 1]
    cal = bundle.get("calibrator")          # Task 2c: calibrated p if the model file has one
    return cal.predict(p) if cal is not None else p


def process_window(bundle, engine, df):
    """Feed one window of flows into the engine. Returns a list of printable lines.
    Only confident flows (p >= MIN_P) are evidence. A window with none of them gives
    exactly ONE recovery step, so recovery depends on time, not on how many flows a source has."""
    lines = []
    if len(df):
        df = df.assign(p=score(bundle, df)).sort_values("Time")
    for ip in IFACES.values():
        raw = df.loc[df["SrcIP"] == ip, "p"].values if len(df) else np.array([])
        n = len(raw)
        strong = raw[raw >= MIN_P]
        n_strong = len(strong)
        if len(strong) > MAX_FEED:
            strong = strong[np.linspace(0, len(strong) - 1, MAX_FEED).astype(int)]
        feed = list(strong) if len(strong) else [0.0]
        out = None
        for p in feed:
            te, st, o = engine.update(ip, float(p))
            out = o or out
        mean_p = float(np.mean(raw)) if n else 0.0
        STATS[ip] = {"flows": n, "strong": int(n_strong), "max_p": round(float(raw.max()), 3) if n else 0.0,
                     "mean_p": round(mean_p, 3), "Te": round(float(te), 3), "state": st}
        lines.append(f"  {ip}: flows={n:5d}  mean_p={mean_p:.2f}  Te={te:.2f}  state={st:8s} {out or ''}")
    return lines


def main():
    bundle = joblib.load("live_model.joblib")
    engine = TrustEngine()
    with open('/tmp/zt_cmds.txt', 'a') as c:
        for ip in IFACES.values():
            c.write('UNBLOCK ' + ip + ' scorer start reset\n')
            c.write('UNLIMIT ' + ip + ' scorer start reset\n')
    print("live scorer running. Ctrl+C to stop.", flush=True)
    while True:
        with tempfile.TemporaryDirectory() as td:
            files = capture(td)
            t0 = time.time()
            df = read_flows(files)
            lines = process_window(bundle, engine, df); open("scorer_log.csv", "a").write("".join(",".join(map(str, [round(time.time(), 1), ip, s["flows"], s["strong"], s["max_p"], s["mean_p"], s["Te"], s["state"]])) + "\n" for ip, s in STATS.items()))
        print(time.strftime("%H:%M:%S"), f"flows={len(df)}  ({time.time() - t0:.1f}s)", flush=True)
        for ln in lines:
            print(ln, flush=True)


if __name__ == "__main__":
    main()