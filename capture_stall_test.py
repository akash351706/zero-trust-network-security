"""Capture-stall test (run on the VM, scorer STOPPED, needs sudo).
Repeats the scorer's capture step many times (3 x tcpdump under timeout, same flags as live_scorer.capture)
and logs, for every window, how long it took to START the three processes and when EACH one exited.
Usage: sudo python3 capture_stall_test.py LABEL NWINDOWS      e.g.  idle 150   or   flood 150
Output: appends to capture_stall_log.csv"""
import os, subprocess, sys, tempfile, time
IFACES = ["s1-eth1", "s1-eth2", "s1-eth3"]
WINDOW, MAX_PKTS = 2, 5000
label, n = sys.argv[1], int(sys.argv[2])
if len(sys.argv) > 3: IFACES = sys.argv[3].split(",")     # for testing only
out = "capture_stall_log.csv"
if not os.path.exists(out):
    open(out, "w").write("label,win,start_s,total_s," + ",".join(f"exit_{i}_s,rc_{i}" for i in IFACES) + ",load1,t_wall\n")
for win in range(1, n + 1):
    with tempfile.TemporaryDirectory() as td:
        t0 = time.monotonic(); procs = []
        for ifc in IFACES:
            cmd = ["timeout", "-k", "1", "-s", "INT", str(WINDOW), "tcpdump", "-n", "-U", "-s", "128",
                   "-c", str(MAX_PKTS), "-i", ifc, "-w", os.path.join(td, ifc + ".pcap")]
            procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        t1 = time.monotonic()
        done = {}
        while len(done) < len(procs):
            for i, p in enumerate(procs):
                if i not in done and p.poll() is not None:
                    done[i] = (time.monotonic() - t0, p.returncode)
            time.sleep(0.01)
        t2 = time.monotonic()
    row = [label, win, round(t1 - t0, 3), round(t2 - t0, 3)]
    for i in range(len(IFACES)): row += [round(done[i][0], 3), done[i][1]]
    row += [round(os.getloadavg()[0], 2), round(time.time(), 1)]
    open(out, "a").write(",".join(map(str, row)) + "\n")
    if t2 - t0 > 3: print(f"window {win}: SLOW {t2 - t0:.1f} s (start {t1 - t0:.2f} s)", flush=True)
    if win % 25 == 0: print(f"{label}: {win}/{n} windows done", flush=True)
print("done", label, n)
