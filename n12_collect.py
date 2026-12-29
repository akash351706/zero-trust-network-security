"""N1 recorded again with the never-stopping capture (Task 6b). Rules: n12_prereg.md.
Same sessions, settings and code as n1_collect.py. Needs tabs 1 and 2 running, live scorer STOPPED.
    sudo ~/score-env/bin/python n12_collect.py smoke    (4 check sessions, about 3 min, files n12_smoke_*.csv)
    sudo ~/score-env/bin/python n12_collect.py          (96 sessions, about 1 hour; run again to resume)"""
import os, shutil, sys, tempfile, time
import joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import n1_collect as C


def fresh_capture():
    """New capture files for each session, so that a flood does not fill the disk. Running before it starts."""
    procs = [c["proc"] for c in ls._CAP.values()]
    ls.stop_capture()
    for p in procs:
        p.wait(timeout=10)
    ls._DIR = None
    ls.restart_windows()
    ls.WINDOW, ls.MARGIN = 0.3, 0.0
    with tempfile.TemporaryDirectory() as td:
        ls.capture(td)
    ls.WINDOW, ls.MARGIN = 2, 1.1
    ls.restart_windows()


def main():
    if not hasattr(ls, "restart_windows"):
        sys.exit("STOP: live_scorer.py is not the never-stopping version")
    smoke = "smoke" in sys.argv[1:]
    pre = "n12_smoke" if smoke else "n12"
    f_s, f_w, f_f = pre + "_sessions.csv", pre + "_windows.csv", pre + "_flows.csv"
    free = shutil.disk_usage("/tmp").free / 1e9
    print(f"free disk space: {free:.1f} GB", flush=True)
    if free < 3:
        sys.exit("STOP: less than 3 GB free. Send a photo.")
    if not os.path.exists("backup.bin"):
        sys.exit("STOP: backup.bin is missing in this folder.")
    pids = {h: H.host_pid(h) for h in ("h1", "h3")}
    for h in ("h1", "h3"):
        C.in_host(pids[h], "tc", "qdisc", "del", "dev", h + "-eth0", "root")
    if C.in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    H.send("UNBLOCK 10.0.0.1 harness", "UNLIMIT 10.0.0.1 harness", "UNBLOCK 10.0.0.3 harness", "UNLIMIT 10.0.0.3 harness")
    time.sleep(2)
    bundle = joblib.load("live_model.joblib")
    old = joblib.load("live_model_before_n1fix.joblib") if os.path.exists("live_model_before_n1fix.joblib") else None
    print("older model for the secondary table:", "found" if old else "NOT found", flush=True)
    if smoke:                                    # the two floods on a clean network are the heaviest case
        keys = [("web", "clean"), ("web", "moderate"), ("syn", "clean"), ("udp", "clean")]
        todo = [{"session": f"{c}-{t}-01", "cond": c, "type": t, "class": C.TYPES[t][0], "split": "cal",
                 "order": i + 1} for i, (t, c) in enumerate(keys)]
        for f in (f_s, f_w, f_f):
            if os.path.exists(f):
                os.remove(f)
    else:
        todo = C.plan(False)                     # same 96 sessions in the same order as Task 6
    done = set(pd.read_csv(f_s)["session"]) if os.path.exists(f_s) else set()
    todo = [s for s in todo if s["session"] not in done]
    print(len(todo), "sessions to record,", len(done), "already done", flush=True)
    ok = True
    for i, s in enumerate(todo, 1):
        fresh_capture()
        t = time.time()
        flows, wins, row = C.run_session(s, bundle, old, pids)
        secs = time.time() - t
        mb = sum(os.path.getsize(c["path"]) for c in ls._CAP.values() if os.path.exists(c["path"])) / 1e6
        if flows:
            C.append(f_f, pd.concat(flows, ignore_index=True))
        C.append(f_w, pd.DataFrame(wins))
        C.append(f_s, pd.DataFrame([row]))       # written last: marks the session complete
        W = pd.DataFrame(wins)
        print(f"[{i}/{len(todo)}] {s['session']:22s} flows {row['flows_total']:6d}  handshakes {int(W.hs_n.sum()):5d}"
              f"  hs_ms {W.hs_rtt_ms.median():7.1f}  {secs:.0f}s  {mb:.0f}MB", flush=True)
        ok &= len(W) == 10 and row["flows_total"] > 0 and secs < 90
        time.sleep(C.COOL)
    if smoke:
        print("CHECK PASSED" if ok else "CHECK FAILED")
    print("done. files:", f_s, f_w, f_f)


if __name__ == "__main__":
    main()
