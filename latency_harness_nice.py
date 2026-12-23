"""Same as latency_harness.py, but the three tcpdump captures run with higher CPU priority (nice -n -15).
Only the capture processes get the priority; the attack tool, controller and scorer are unchanged.
Run (scorer stopped):  sudo ~/score-env/bin/python latency_harness_nice.py syn_flood runs=30 debug"""
import os, subprocess
from subprocess import DEVNULL
import latency_harness as H
import live_scorer as ls

def capture_nice(tmpdir):
    procs = []
    for ifc in ls.IFACES:
        path = os.path.join(tmpdir, ifc + ".pcap")
        cmd = ["timeout", "-k", "1", "-s", "INT", str(ls.WINDOW), "nice", "-n", "-15", "tcpdump", "-n", "-U", "-s", "128",
               "-c", str(ls.MAX_PKTS), "-i", ifc, "-w", path]
        procs.append((ifc, path, subprocess.Popen(cmd, stdout=DEVNULL, stderr=DEVNULL)))
    for _, _, p in procs:
        p.wait()
    return [(i, p) for i, p, _ in procs if os.path.exists(p) and os.path.getsize(p) > 24]

ls.capture = capture_nice
if __name__ == "__main__":
    print("NICE MODE: tcpdump runs with nice -n -15", flush=True)
    H.main()
