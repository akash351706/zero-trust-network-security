"""Task 7d diagnostic. Rules: n10_prereg.md. Writes n10_flows.csv. About 10 minutes.
Needs the controller (tab 1) and Mininet with the web server on h2 (tab 2). Live scorer and bridge stopped.
    sudo ~/score-env/bin/python n10_diag.py"""
import os, subprocess, tempfile, time
from subprocess import DEVNULL
import joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import n7_live as L

ATTACKER, SERVER = "10.0.0.1", "10.0.0.2"


def capture(tmpdir, immediate):
    """Same as live_scorer.capture, with the flag switched on or off."""
    procs = []
    for ifc in ls.IFACES:
        path = os.path.join(tmpdir, ifc + ".pcap")
        cmd = ["timeout", "-k", "1", "-s", "INT", "2", "tcpdump", "-n", "-U", "-s", "128",
               "-c", str(ls.MAX_PKTS), "-i", ifc, "-w", path] + (["--immediate-mode"] if immediate else [])
        procs.append((ifc, path, subprocess.Popen(cmd, stdout=DEVNULL, stderr=DEVNULL)))
    for _, _, p in procs:
        p.wait()
    return [(i, p) for i, p, _ in procs if os.path.exists(p) and os.path.getsize(p) > 24]


def main():
    bundle = joblib.load("live_model.joblib")
    pid = H.host_pid("h1")
    L.reset(pid)
    rows = []
    for i in range(200):
        immediate = (i // 10) % 2 == 0
        with tempfile.TemporaryDirectory() as td:
            running = [L.start_counter(td, "s1-eth1"), L.start_counter(td, "s1-eth2")]
            time.sleep(0.7)
            sender = subprocess.Popen(["mnexec", "-a", pid, "sh", "-c",
                                       "sleep 0.5; " + " ".join(L.SYN + ["-c", "1", SERVER])],
                                      stdout=DEVNULL, stderr=DEVNULL)
            df = ls.read_flows(capture(td, immediate))
            sender.wait(timeout=10)
            for proc, path in running:
                L.stop_counter(proc, path)
        mine = df[df.SrcIP == ATTACKER] if len(df) else df
        base = dict(i=i, immediate=int(immediate), flows=len(mine))
        if len(mine):
            for p, (_, f) in zip(ls.score(bundle, mine), mine.iterrows()):
                rows.append(dict(base, p=float(p), **f.to_dict()))
        else:
            rows.append(dict(base, p=None))
        if (i + 1) % 10 == 0:
            d = pd.DataFrame(rows)
            d.to_csv("n10_flows.csv", index=False)
            for m, g in d.dropna(subset=["p"]).groupby("immediate"):
                print(f"[{i + 1}/200] {'immediate' if m else 'normal   '} flows={len(g)}"
                      f"  share p<0.5: {(g.p < 0.5).mean():.2f}"
                      f"  median duration: {g['Flow Duration'].median():.0f}", flush=True)
    print("done. file: n10_flows.csv")


if __name__ == "__main__":
    main()
