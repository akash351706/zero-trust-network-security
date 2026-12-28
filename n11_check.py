"""Task 7e check of the never-stopping capture. Rules: n11_prereg.md. About 10 minutes.
Run by n11_live.py before its first run; can also be run alone. Writes n11_check_stream.csv, n11_check_flows.csv."""
import os, signal, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import dpkt, joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import n7_live as L

ATTACKER, SERVER, IFACE = "10.0.0.1", "10.0.0.2", "s1-eth1"


def ports(path):
    """Source ports of the attacker's SYN packets in a capture file."""
    out = set()
    with open(path, "rb") as fh:
        for _, buf in dpkt.pcap.Reader(fh):
            ip = dpkt.ethernet.Ethernet(buf).data
            if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.tcp.TCP):
                if ".".join(map(str, ip.src)) == ATTACKER and ip.data.flags & 0x12 == 0x02:
                    out.add(ip.data.sport)
    return out


def stream(pid):
    ls.WINDOW, ls.MARGIN, ls.CONTIGUOUS = 2, 1.1, True
    ls.restart_windows()
    seen, rows = set(), []
    with tempfile.TemporaryDirectory() as td:
        ref = os.path.join(td, "ref.pcap")
        r = subprocess.Popen(["tcpdump", "-n", "-U", "-s", "128", "-i", IFACE, "-w", ref, "src host " + ATTACKER],
                             stdout=DEVNULL, stderr=DEVNULL)
        time.sleep(0.7)
        sender = subprocess.Popen(["mnexec", "-a", pid] + L.SYN + ["-c", "1200", "-i", "u50000", SERVER],
                                  stdout=DEVNULL, stderr=DEVNULL)
        extra, n = 1, 0
        while sender.poll() is None or extra:
            extra -= sender.poll() is not None
            n += 1
            with tempfile.TemporaryDirectory() as wd:
                got = set()
                for ifc, path in ls.capture(wd):
                    if ifc == IFACE:
                        got = ports(path)
            seen |= got
            rows.append(dict(window=n, syns=len(got)))
            print(f"check 1: window {n}, {len(got)} packets", flush=True)
            time.sleep(0.3)                        # stands for the scorer being busy
        time.sleep(1.5)
        r.send_signal(signal.SIGINT)
        r.wait(timeout=10)
        sent = ports(ref)
    share = len(sent & seen) / max(len(sent), 1)
    pd.DataFrame(rows).assign(sent_total=len(sent), found_total=len(sent & seen)).to_csv("n11_check_stream.csv",
                                                                                       index=False)
    return len(sent), share


def singles(pid, bundle):
    ls.WINDOW, ls.MARGIN, ls.CONTIGUOUS = 2, 1.1, False
    rows = []
    for i in range(100):
        with tempfile.TemporaryDirectory() as td:
            running = [L.start_counter(td, "s1-eth1"), L.start_counter(td, "s1-eth2")]
            time.sleep(0.7)
            sender = subprocess.Popen(["mnexec", "-a", pid, "sh", "-c",
                                       "sleep 0.5; " + " ".join(L.SYN + ["-c", "1", SERVER])],
                                      stdout=DEVNULL, stderr=DEVNULL)
            df = ls.read_flows(ls.capture(td))
            sender.wait(timeout=10)
            for proc, path in running:
                L.stop_counter(proc, path)
        mine = df[df.SrcIP == ATTACKER] if len(df) else df
        if len(mine):
            for p, (_, f) in zip(ls.score(bundle, mine), mine.iterrows()):
                rows.append(dict(i=i, flows=len(mine), p=float(p), **f.to_dict()))
        else:
            rows.append(dict(i=i, flows=0, p=None))
        if (i + 1) % 10 == 0:
            d = pd.DataFrame(rows)
            d.to_csv("n11_check_flows.csv", index=False)
            g = d.dropna(subset=["p"])
            print(f"check 2: {i + 1}/100  share p<0.5: {(g.p < 0.5).mean():.2f}"
                  f"  median duration: {g['Flow Duration'].median():.0f}", flush=True)
    return pd.DataFrame(rows)


def main():
    bundle = joblib.load("live_model.joblib")
    pid = H.host_pid("h1")
    L.reset(pid)
    with tempfile.TemporaryDirectory() as td:
        ls.WINDOW = 1
        ls.capture(td)                             # start the captures
    sent, share = stream(pid)
    d = singles(pid, bundle)
    g = d.dropna(subset=["p"])
    low, dur = (g.p < 0.5).mean(), g["Flow Duration"].median()
    ok = [sent >= 1100 and share >= 0.98, len(g) >= 95 and low <= 0.08, dur <= 100]
    print(f"1. stream: {100 * share:.1f}% of {sent} packets found (need 98)  {'PASS' if ok[0] else 'FAIL'}")
    print(f"2. low scores: {100 * low:.0f}% of {len(g)} flows (at most 8)  {'PASS' if ok[1] else 'FAIL'}")
    print(f"3. median duration: {dur:.0f} us (at most 100)  {'PASS' if ok[2] else 'FAIL'}")
    print("CHECK PASSED" if all(ok) else "CHECK FAILED", flush=True)
    return all(ok)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
