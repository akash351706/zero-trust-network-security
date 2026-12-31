"""Task 8, AWS part of E5. Rules: task8_prereg.md and task8_aws_prereg.md. Run again to resume.
    ~/score-env/bin/python t8aws_run.py cold          20 cold and 20 warm direct calls (NO sudo; needs the temporary permission)
    sudo ~/score-env/bin/python t8aws_run.py live     20 SYN floods inside Mininet (needs tab 1, tab 2 and the bridge)"""
import base64, csv, json, os, re, subprocess, sys, time

FUNCTION, REGION, IP, H1 = "zt-block", "ap-south-1", "10.20.1.50", "10.0.0.1"
COLD_CSV, LIVE_CSV, WIN_CSV, BRIDGE_LOG = "t8aws_cold.csv", "t8aws_live.csv", "t8aws_windows.csv", "aws_bridge_log.csv"
PAIRS, RUNS = 20, 20


def append(path, rows):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        if new:
            w.writeheader()
        w.writerows(rows)


def count(path):
    if not os.path.exists(path):
        return 0
    with open(path, newline="") as f:
        return sum(1 for _ in csv.DictReader(f))


# ---------- direct calls ----------
def set_env(client, env):
    client.update_function_configuration(FunctionName=FUNCTION, Environment={"Variables": env})
    for _ in range(90):
        time.sleep(1)
        status = client.get_function_configuration(FunctionName=FUNCTION).get("LastUpdateStatus")
        if status == "Successful":
            return
        if status == "Failed":
            break
    raise RuntimeError("the Lambda update did not finish")


def call(client, action):
    payload = {"action": action, "ip": IP, "decision_id": "t8aws", "reason": "T8 timing"}
    t0 = time.time()
    try:
        r = client.invoke(FunctionName=FUNCTION, Payload=json.dumps(payload).encode(), LogType="Tail")
        body = json.loads(r["Payload"].read() or b"{}")
    except Exception as exc:                        # a failed call is kept as a row
        return {"t_sent": round(t0, 3), "call_s": round(time.time() - t0, 3),
                "status": "ERROR " + type(exc).__name__, "init_ms": ""}
    t1 = time.time()
    log = base64.b64decode(r.get("LogResult", "")).decode(errors="replace")
    init = re.search(r"Init Duration: ([\d.]+) ms", log)
    status = "ERROR" if r.get("FunctionError") else body.get("status", "?")
    return {"t_sent": round(t0, 3), "call_s": round(t1 - t0, 3), "status": status,
            "init_ms": float(init.group(1)) if init else ""}


def cold(client=None):
    if client is None:
        import boto3
        from botocore.config import Config
        client = boto3.client("lambda", region_name=REGION,
                              config=Config(connect_timeout=3, read_timeout=30, retries={"total_max_attempts": 1}))
    try:
        cfg = client.get_function_configuration(FunctionName=FUNCTION)
    except Exception as exc:
        sys.exit("STOP: cannot read the function settings (is the temporary permission added?): " + type(exc).__name__)
    env = dict(cfg.get("Environment", {}).get("Variables", {}))
    env.pop("COLD", None)
    if "BUCKET" not in env or "NACL_ID" not in env:
        sys.exit("STOP: the function variables could not be read. Nothing was changed.")
    fault = env.get("FAULT", "")
    print(f"FAULT value on the function: {fault!r}", flush=True)
    if fault in ("fail", "delay"):                 # the only two values the function acts on
        sys.exit("STOP: the test fault is still switched on. Nothing was changed.")
    done = count(COLD_CSV) // 2
    print(f"{PAIRS - done} pairs to do, {done} already done", flush=True)
    try:
        for pair in range(done + 1, PAIRS + 1):
            set_env(client, {**env, "COLD": str(time.time_ns())})
            a = call(client, "block")
            call(client, "unblock")
            b = call(client, "block")
            call(client, "unblock")
            append(COLD_CSV, [{"pair": pair, "kind": "cold", **a}, {"pair": pair, "kind": "warm", **b}])
            print(f"[{pair}/{PAIRS}] cold {a['call_s']} s ({a['status']}, init {a['init_ms']}) | "
                  f"warm {b['call_s']} s ({b['status']})", flush=True)
    finally:
        try:
            call(client, "unblock")
        finally:
            set_env(client, env)
            print("function variables put back", flush=True)
    print("done. file:", COLD_CSV)


# ---------- live runs ----------
def bridge_answer(since, log=BRIDGE_LOG):
    """First successful answer to a block of h1 seen after 'since'."""
    if not os.path.exists(log):
        return None
    with open(log, newline="") as f:
        for r in csv.DictReader(f):
            if r["action"] == "block" and r["lab_ip"] == H1 and float(r["t_seen"]) >= since and not r["error"]:
                return r
    return None


def live():
    import joblib
    import latency_harness as H
    import live_scorer as ls
    import t8_run as T
    from t8b_run import wait_idle
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():
        T.netem(pid, h, "")
    bundle = joblib.load("live_model.joblib")
    T.kill_tools()
    if subprocess.run(["mnexec", "-a", pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/"]).returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    t0 = time.time()                      # bridge check: an unblock must reach AWS and be logged
    H.send(f"UNBLOCK {H1} check")
    time.sleep(8)
    ok = False
    if os.path.exists(BRIDGE_LOG):
        with open(BRIDGE_LOG, newline="") as f:
            ok = any(float(r["t_seen"]) >= t0 - 1 and r["lab_ip"] == H1 and not r["error"] for r in csv.DictReader(f))
    if not ok:
        sys.exit("STOP: the AWS bridge did not answer. Start it in tab 3 (from this folder) and check for errors there.")
    done = count(LIVE_CSV)
    print(f"{RUNS - done} runs to do, {done} already done", flush=True)
    try:
        for i in range(done + 1, RUNS + 1):
            job = {"id": f"AWS-live-{i:02d}", "part": "AWS", "attack": "syn_flood", "cond": "clean",
                   "window_s": 2, "run": i}
            idle = wait_idle()
            row, wins = T.attack_run(bundle, pids["h1"], job)
            ans = bridge_answer(row["t_attack"]) if row["t_attack"] else None
            aws = {"aws_s": round(float(ans["t_end"]) - row["t_attack"], 3) if ans else "",
                   "aws_call_s": ans["call_s"] if ans else "", "aws_attempt": ans["attempt"] if ans else "",
                   "aws_status": ans["status"] if ans else "NO ANSWER"}
            T.append(WIN_CSV, wins)
            append(LIVE_CSV, [{**row, **aws, **idle}])
            print(f"[{i}/{RUNS}] SDN block {row['block_s']} s | AWS answer {aws['aws_s']} s ({aws['aws_status']}) "
                  f"| load {idle['load_start']}", flush=True)
    finally:
        ls.stop_capture()
        T.kill_tools()
        T.netem(pids["h1"], "h1", "")
        H.send(f"UNBLOCK {H1} t8", f"UNLIMIT {H1} t8")
    print("done. files:", LIVE_CSV, WIN_CSV)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "cold":
        cold()
    elif mode == "live":
        live()
    else:
        sys.exit("say cold or live")
