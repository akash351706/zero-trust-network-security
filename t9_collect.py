"""Task 9 recording (VM). Harder sessions for the ablation. Rules: t9_prereg.md.
No trust engine runs and nothing is blocked. Needs tabs 1 and 2 running, live scorer and bridge STOPPED.
    sudo ~/score-env/bin/python t9_collect.py      (check first, then 160 sessions; run again to resume)"""
import os, random, shutil, sys, time
import joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import n1_collect as C
from n12_collect import fresh_capture

NET = {"moderate": "delay 200ms 40ms loss 10%", "severe": "delay 300ms 60ms loss 20%"}
REPEATS = 10


def plan():
    keys = [(t, c, k) for c in NET for t in C.TYPES for k in range(1, REPEATS + 1)]
    random.Random(9).shuffle(keys)
    return [{"session": f"{c}-{t}-{k:02d}", "cond": c, "type": t, "class": C.TYPES[t][0], "split": "test",
             "order": i + 1} for i, (t, c, k) in enumerate(keys)]


def record(todo, pre, bundle, pids):
    f_s, f_w, f_f = pre + "_sessions.csv", pre + "_windows.csv", pre + "_flows.csv"
    done = set(pd.read_csv(f_s)["session"]) if os.path.exists(f_s) else set()
    for f in (f_w, f_f):                                   # drop rows of a session that was interrupted
        if os.path.exists(f):
            d = pd.read_csv(f)
            if (~d["session"].isin(done)).any():
                d[d["session"].isin(done)].to_csv(f, index=False)
    todo = [s for s in todo if s["session"] not in done]
    print(len(todo), "sessions to record,", len(done), "already done", flush=True)
    ok = True
    for i, s in enumerate(todo, 1):
        fresh_capture()
        t = time.time()
        C.NETEM = NET[s["cond"]]                           # run_session applies NETEM when cond is "moderate"
        flows, wins, row = C.run_session({**s, "cond": "moderate"}, bundle, None, pids)
        row["cond"] = s["cond"]
        secs = time.time() - t
        if flows:
            C.append(f_f, pd.concat(flows, ignore_index=True))
        C.append(f_w, pd.DataFrame(wins))
        C.append(f_s, pd.DataFrame([row]))                 # written last: marks the session complete
        print(f"[{i}/{len(todo)}] {s['session']:24s} flows {row['flows_total']:6d}  {secs:.0f}s", flush=True)
        ok &= len(wins) == 10 and row["flows_total"] > 0 and secs < 90
        time.sleep(C.COOL)
    return ok


def main():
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
    if not os.path.exists("t9_sessions.csv"):              # check first, on the hardest network
        for f in ("t9_check_sessions.csv", "t9_check_windows.csv", "t9_check_flows.csv"):
            if os.path.exists(f):
                os.remove(f)
        keys = ["web", "backup", "syn", "slowloris"]
        chk = [{"session": f"severe-{t}-00", "cond": "severe", "type": t, "class": C.TYPES[t][0], "split": "check",
                "order": i + 1} for i, t in enumerate(keys)]
        if not record(chk, "t9_check", bundle, pids):
            sys.exit("CHECK FAILED. Send a photo.")
        print("CHECK PASSED", flush=True)
    record(plan(), "t9", bundle, pids)
    print("done. files: t9_sessions.csv t9_windows.csv t9_flows.csv")


if __name__ == "__main__":
    main()
