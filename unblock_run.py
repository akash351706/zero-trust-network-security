"""Unblock time, 10 runs. Rules: unblock_prereg.md.
Needs tab 1 (controller) and tab 2 (Mininet, web server on h2). Live scorer and bridge stopped.
    sudo ~/score-env/bin/python unblock_run.py        (run again to resume)"""
import json, os, random, subprocess, sys, tempfile, threading, time
from subprocess import DEVNULL
import joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import t8_run as T
from zt_engine import TrustEngine

RUNS, WIN = "unblock_runs.csv", "unblock_windows.csv"
FLOOD_S, LIMIT_S = 10, 240
ATTACKS = {"syn_flood": ["timeout", str(FLOOD_S), "hping3", "-S", "--flood", "-p", "80", "10.0.0.2"],
           "udp_flood": ["timeout", str(FLOOD_S), "hping3", "--udp", "--flood", "-p", "80", "10.0.0.2"]}


def drop_rule():
    """Does the switch hold a drop rule for h1 now?"""
    try:
        r = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], capture_output=True, text=True)
    except OSError:
        return None
    if r.returncode != 0:
        return None
    return any(f"nw_src={T.H1} " in ln and "actions=drop" in ln for ln in r.stdout.splitlines())


def audit_after(t0):
    """First BLOCK after t0, the first UNBLOCK after that, the first UNLIMIT after that."""
    want, got = ["BLOCK", "UNBLOCK", "UNLIMIT"], {}
    if os.path.exists(H.AUDIT):
        with open(H.AUDIT) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if want and r.get("ip") == T.H1 and r.get("t", 0) >= t0 and r.get("action") == want[0]:
                    got[want.pop(0)] = r["t"]
    return got


def one(bundle, pid, job):
    H.send(f"UNBLOCK {T.H1} unblocktest", f"UNLIMIT {T.H1} unblocktest")
    time.sleep(2)
    T.fresh_capture(2)
    engine = TrustEngine()
    wins, state = [], {}

    def window():
        with tempfile.TemporaryDirectory() as td:
            files = ls.capture(td)
            end = ls._LAST_END
            df = ls.read_flows(files)
            ls.process_window(bundle, engine, df)
        st = ls.STATS.get(T.H1, {})
        wins.append({"id": job["id"], "win": len(wins) + 1, "end": round(end, 3), "done": round(time.time(), 3),
                     "h1_flows": st.get("flows", 0), "h1_strong": st.get("strong", 0), "h1_max_p": st.get("max_p", 0.0),
                     "Te": st.get("Te", 1.0), "state": st.get("state", "")})
        return st.get("state", "")

    window()
    state["start"] = time.time()
    proc = subprocess.Popen(["mnexec", "-a", pid] + ATTACKS[job["attack"]], stdout=DEVNULL, stderr=DEVNULL)

    def wait_end():
        proc.wait()
        state["end"] = time.time()

    threading.Thread(target=wait_end, daemon=True).start()
    seen_drop, blocked = None, False
    try:
        while time.time() < state["start"] + FLOOD_S + LIMIT_S:
            s = window()
            if s == "blocked" and not blocked:
                blocked = True
                time.sleep(0.5)                  # the controller reads its command file every 0.2 s
                seen_drop = drop_rule()
            if blocked and s == "ok":
                break
        time.sleep(0.6)
    finally:
        proc.terminate()
        T.kill_tools()
    time.sleep(0.5)
    end = state.get("end", state["start"] + FLOOD_S)
    a = audit_after(state["start"])
    reach = T.in_host(pid, "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode == 0
    row = {**job, "t_start": round(state["start"], 3), "flood_s": round(end - state["start"], 3),
           "block_s": round(a["BLOCK"] - state["start"], 3) if "BLOCK" in a else None,
           "unblock_s": round(a["UNBLOCK"] - end, 3) if "UNBLOCK" in a else None,
           "normal_s": round(a["UNLIMIT"] - end, 3) if "UNLIMIT" in a else None,
           "drop_rule_seen": seen_drop, "reach_after": reach, "windows": len(wins)}
    H.send(f"UNBLOCK {T.H1} unblocktest", f"UNLIMIT {T.H1} unblocktest")
    return row, wins


def plan():
    jobs = [{"id": f"U-{atk}-{r}", "attack": atk, "run": r} for atk in ATTACKS for r in range(1, 6)]
    random.Random(6).shuffle(jobs)
    return jobs


def main():
    pids = {h: H.host_pid(h) for h in ("h1", "h3")}
    T.netem(pids["h1"], "h1", "")
    T.kill_tools()
    if T.in_host(pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/").returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    bundle = joblib.load("live_model.joblib")
    done = set(pd.read_csv(RUNS)["id"]) if os.path.exists(RUNS) else set()
    todo = [j for j in plan() if j["id"] not in done]
    print(f"{len(todo)} runs to do (about 2 and a half minutes each), {len(done)} already done", flush=True)
    try:
        for i, job in enumerate(todo, 1):
            row, wins = one(bundle, pids["h1"], job)
            if row["block_s"] is None and i == 1 and not done:
                sys.exit("STOP: the first flood was not blocked. Send a photo.")
            T.append(WIN, wins)
            T.append(RUNS, [row])                # run row written last (resume)
            print(f"[{i}/{len(todo)}] {job['id']:16s} block {row['block_s']} s | unblock {row['unblock_s']} s | "
                  f"normal {row['normal_s']} s | reach {row['reach_after']}", flush=True)
    finally:
        ls.stop_capture()
        T.kill_tools()
        H.send(f"UNBLOCK {T.H1} unblocktest", f"UNLIMIT {T.H1} unblocktest")
    print("ALL DONE. files:", RUNS, WIN)


if __name__ == "__main__":
    main()
