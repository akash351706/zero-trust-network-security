"""Task 7b diagnostic. Rules: n8_prereg.md. Writes n8_window.csv and n8_flows.csv. About 13 minutes.
Needs the controller (tab 1) and Mininet with the web server on h2 (tab 2). Live scorer and bridge stopped.
    sudo ~/score-env/bin/python n8_diag.py"""
import os, signal, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import dpkt, joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import n7_live as L

ATTACKER, SERVER, IFACE = "10.0.0.1", "10.0.0.2", "s1-eth1"


def syns(path):
    """(source port, time) of every SYN from the attacker in a capture file."""
    out = []
    with open(path, "rb") as fh:
        for ts, buf in dpkt.pcap.Reader(fh):
            ip = dpkt.ethernet.Ethernet(buf).data
            if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.tcp.TCP):
                tcp = ip.data
                if ".".join(map(str, ip.src)) == ATTACKER and tcp.flags & 0x12 == 0x02:
                    out.append((tcp.sport, ts))
    return out


def part_a(pid):
    rows = []
    for trial in range(60):
        mode = "current" if trial % 2 == 0 else "immediate"
        with tempfile.TemporaryDirectory() as td:
            ref, win = os.path.join(td, "ref.pcap"), os.path.join(td, "win.pcap")
            r = subprocess.Popen(["tcpdump", "-n", "-U", "--immediate-mode", "-s", "128", "-i", IFACE, "-w", ref,
                                  "src host " + ATTACKER], stdout=DEVNULL, stderr=DEVNULL)
            time.sleep(0.7)
            cmd = ["timeout", "-k", "1", "-s", "INT", "2", "tcpdump", "-n", "-U", "-s", "128", "-c", "5000",
                   "-i", IFACE, "-w", win] + (["--immediate-mode"] if mode == "immediate" else [])
            t0 = time.time()
            w = subprocess.Popen(cmd, stdout=DEVNULL, stderr=DEVNULL)
            s = subprocess.Popen(["mnexec", "-a", pid] + L.SYN + ["-c", "50", "-i", "u50000", SERVER],
                                 stdout=DEVNULL, stderr=DEVNULL)
            w.wait()
            t1 = time.time()
            s.wait(timeout=20)
            time.sleep(0.7)
            r.send_signal(signal.SIGINT)
            r.wait(timeout=10)
            got = {p for p, _ in syns(win)} if os.path.exists(win) and os.path.getsize(win) > 24 else set()
            sent = syns(ref)
        for port, ts in sent:
            rows.append(dict(trial=trial, mode=mode, sport=port, offset=round(ts - t0, 4),
                             window_s=round(t1 - t0, 3), captured=int(port in got)))
        inside = [port in got for port, ts in sent if ts - t0 <= 2.0]
        print(f"A [{trial + 1}/60] {mode:9s} sent={len(sent)}  captured of those sent in the first 2 s: "
              f"{sum(inside)}/{len(inside)}", flush=True)
    pd.DataFrame(rows).to_csv("n8_window.csv", index=False)


def part_b(pid, bundle):
    rows = []
    ls.WINDOW = 2
    for i in range(200):
        counters = (i // 10) % 2 == 0
        with tempfile.TemporaryDirectory() as td:
            running = [L.start_counter(td, "s1-eth1"), L.start_counter(td, "s1-eth2")] if counters else []
            if running:
                time.sleep(0.7)
            sender = subprocess.Popen(["mnexec", "-a", pid, "sh", "-c",
                                       "sleep 0.5; " + " ".join(L.SYN + ["-c", "1", SERVER])],
                                      stdout=DEVNULL, stderr=DEVNULL)
            df = ls.read_flows(ls.capture(td))
            sender.wait(timeout=10)
            for proc, path in running:
                L.stop_counter(proc, path)
        mine = df[df.SrcIP == ATTACKER] if len(df) else df
        base = dict(i=i, counters=int(counters), flows=len(mine))
        if len(mine):
            for p, (_, f) in zip(ls.score(bundle, mine), mine.iterrows()):
                rows.append(dict(base, p=float(p), **f.to_dict()))
        else:
            rows.append(dict(base, p=None))
        if (i + 1) % 10 == 0:
            d = pd.DataFrame(rows)
            for c, g in d.groupby("counters"):
                print(f"B [{i + 1}/200] counters {'on ' if c else 'off'} flows={int(g.p.notna().sum())}"
                      f"  share p<0.5: {(g.p < 0.5).sum() / max(g.p.notna().sum(), 1):.2f}", flush=True)
            d.to_csv("n8_flows.csv", index=False)


def main():
    bundle = joblib.load("live_model.joblib")
    pid = H.host_pid("h1")
    L.reset(pid)                       # make sure the attacker is not blocked from an earlier run
    part_a(pid)
    time.sleep(2)
    part_b(pid, bundle)
    print("done. files: n8_window.csv n8_flows.csv")


if __name__ == "__main__":
    main()
