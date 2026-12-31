"""Speed stage A recording. Rules: speed_prereg.md.
Needs tab 1 (controller) and tab 2 (Mininet, web server on h2). Live scorer and bridge stopped.
    sudo ~/score-env/bin/python speed_run.py        (check first, then all runs; run again to resume)"""
import os, random, shutil, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import joblib, numpy as np, pandas as pd
import latency_harness as H
import live_scorer as ls
import t8_run as T
import t8b_run as B
import n7_live as L
import fast_scorer as F
from zt_engine import TrustEngine

ATT, WIN, BEN, CAP = "speed_attacks.csv", "speed_windows.csv", "speed_benign.csv", "speed_capture_flows.csv"
N_CHECK = 200                       # single SYN flows in the capture check
CFG = {"current": {"window": 2, "margin": 1.1}, "fast": {"window": F.WINDOW, "margin": F.MARGIN}}


def use(name):
    """Switch the live scorer, and the harness that drives it, to one setting."""
    F.restore()
    T.TrustEngine = TrustEngine
    if name == "fast":
        F.apply()
        F.FastEngine.window_s = F.WINDOW
        T.TrustEngine = F.FastEngine
    T.M = CFG[name]["margin"]


def capture_check(bundle, pid):
    """200 single SYN flows, blocks of 10 alternating between the two captures (both 2 s windows)."""
    rows = []
    if os.path.exists(CAP) and len(pd.read_csv(CAP)["i"].unique()) >= N_CHECK:
        return
    for i in range(N_CHECK):
        mode = "old" if (i // 10) % 2 == 0 else "new"
        if i % 10 == 0:
            F.restore()
            if mode == "new":
                ls._start, ls.MARGIN, T.M = F._start, F.MARGIN, F.MARGIN
            else:
                T.M = 1.1
            T.fresh_capture(2)
            with tempfile.TemporaryDirectory() as td:
                ls.capture(td)
        at = ls._LAST_END + 1.5
        sender = subprocess.Popen(["mnexec", "-a", pid, "sh", "-c",
                                   f"sleep {max(0.0, at - time.time()):.3f}; " + " ".join(L.SYN + ["-c", "1", "10.0.0.2"])],
                                  stdout=DEVNULL, stderr=DEVNULL)
        with tempfile.TemporaryDirectory() as td:
            df = ls.read_flows(ls.capture(td))
        sender.wait(timeout=10)
        mine = df[df.SrcIP == T.H1] if len(df) else df
        if len(mine):
            for p, dur in zip(ls.score(bundle, mine), mine["Flow Duration"]):
                rows.append({"i": i, "mode": mode, "flows": len(mine), "p": float(p), "duration_us": float(dur)})
        else:
            rows.append({"i": i, "mode": mode, "flows": 0, "p": None, "duration_us": None})
        if (i + 1) % 20 == 0 or i + 1 == N_CHECK:
            pd.DataFrame(rows).to_csv(CAP, index=False)
            print(f"  capture check {i + 1}/{N_CHECK}", flush=True)
    F.restore()


def benign(bundle, pid, job, dur=T.DUR):
    """One capture of normal traffic from h3, judged offline by both settings."""
    T.netem(pid, "h3", T.NOISY if job["type"] == "noisy" else "")
    script = f"/tmp/zt_speed_{job['type']}.py"
    with open(script, "w") as f:
        f.write(T.GEN[job["type"]])
    tmp = tempfile.mkdtemp(prefix="zt_speedcap_")
    path = os.path.join(tmp, "h3.pcap")
    dump = subprocess.Popen(["tcpdump", "-n", "-U", "-s", "128", "-i", "s1-eth3", "-w", path], stdout=DEVNULL, stderr=DEVNULL)
    rows = []
    try:
        time.sleep(1.0)
        start = time.time()
        gen = subprocess.Popen(["mnexec", "-a", pid, "python3", script, str(dur), str(100 + job["run"])],
                               stdout=DEVNULL, stderr=DEVNULL)
        time.sleep(dur + 1.5)
        gen.terminate()
        T.kill_tools()
        time.sleep(1.0)
        dump.terminate()
        dump.wait(timeout=15)
        head, recs = T.cut(path)
        for name, c in CFG.items():
            use(name)
            W = c["window"]
            engine = T.TrustEngine(send=False)
            row = {"id": job["id"], "type": job["type"], "run": job["run"], "cfg": name, "flows": 0,
                   "limited": False, "blocked": False, "min_Te": 1.0}
            for i in range(int(np.ceil((dur + 2) / W))):
                t0 = start + i * W
                keep = [r for ts, r in recs if t0 <= ts < t0 + W][:ls.MAX_PKTS]
                df = pd.DataFrame()
                if keep:
                    wp = os.path.join(tmp, "w.pcap")
                    with open(wp, "wb") as fh:
                        fh.write(head + b"".join(keep))
                    df = ls.read_flows([("s1-eth3", wp)])
                row["flows"] += len(df)
                ls.process_window(bundle, engine, df)
                st = ls.STATS[T.H3]
                row["min_Te"] = min(row["min_Te"], st["Te"])
                row["limited"] |= st["state"] in ("limited", "blocked")
                row["blocked"] |= st["state"] == "blocked"
            rows.append(row)
    finally:
        F.restore()
        if dump.poll() is None:
            dump.terminate()
        T.kill_tools()
        T.netem(pid, "h3", "")
        shutil.rmtree(tmp, ignore_errors=True)
    time.sleep(2)
    return rows


def plan():
    a = [{"id": f"S-{atk}-{cfg}-{r:02d}", "attack": atk, "cond": "clean", "window_s": CFG[cfg]["window"],
          "cfg": cfg, "run": r} for atk in T.ATTACKS for cfg in CFG for r in range(1, 21)]
    random.Random(4).shuffle(a)
    b = [{"id": f"SB-{t}-{r:02d}", "type": t, "run": r}
         for t in ("web", "flash", "admin", "backup", "noisy") for r in range(1, 11)]
    random.Random(5).shuffle(b)
    return a, b


def main():
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():
        T.netem(pid, h, "")
    bundle = joblib.load("live_model.joblib")
    T.kill_tools()
    if not os.path.exists("backup.bin"):
        sys.exit("STOP: backup.bin is missing in this folder.")
    if T.in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    try:
        print("CHECK (about 1 minute)", flush=True)
        ok = True
        for name, c in CFG.items():
            use(name)
            row, _ = T.attack_run(bundle, pids["h1"], {"id": "check-" + name, "attack": "syn_flood", "cond": "clean",
                                                       "window_s": c["window"]})
            print(f"  syn flood, {name}: blocked after {row['block_s']} s", flush=True)
            ok &= row["block_s"] is not None
        if not ok:
            sys.exit("STOP: check failed, the long run is not started. Send a photo.")
        print("CHECK PASSED", flush=True)
        attacks, normals = plan()
        print("part A: capture check (about 10 minutes)", flush=True)
        capture_check(bundle, pids["h1"])
        done = set(pd.read_csv(ATT)["id"]) if os.path.exists(ATT) else set()
        todo = [j for j in attacks if j["id"] not in done]
        print(f"part B: {len(todo)} attack runs to do", flush=True)
        for i, job in enumerate(todo, 1):
            idle = B.wait_idle()
            use(job["cfg"])
            row, wins = T.attack_run(bundle, pids["h1"], job)
            T.append(WIN, [{**w, "cfg": job["cfg"]} for w in wins])
            T.append(ATT, [{**row, **idle}])      # run row written last (resume)
            print(f"[{i}/{len(todo)}] {job['id']:28s} block {row['block_s']} s", flush=True)
        done = set(pd.read_csv(BEN)["id"]) if os.path.exists(BEN) else set()
        todo = [j for j in normals if j["id"] not in done]
        print(f"part C: {len(todo)} normal sessions to do", flush=True)
        for i, job in enumerate(todo, 1):
            rows = benign(bundle, pids["h3"], job)
            T.append(BEN, rows)
            print(f"[{i}/{len(todo)}] {job['id']:18s} "
                  + "  ".join(f"{r['cfg']}:{'BLOCK' if r['blocked'] else 'limit' if r['limited'] else 'ok'}" for r in rows),
                  flush=True)
    finally:
        ls.stop_capture()
        F.restore()
        T.kill_tools()
        for h in ("h1", "h3"):
            T.netem(pids[h], h, "")
        H.send(f"UNBLOCK {T.H1} t8", f"UNLIMIT {T.H1} t8")
    print("ALL DONE. files:", ATT, WIN, BEN, CAP)


if __name__ == "__main__":
    main()
