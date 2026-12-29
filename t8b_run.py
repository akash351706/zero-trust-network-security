"""Task 8b: the 160 E4/E5 timing runs again, waiting for an idle machine. Rules: task8b_prereg.md.
    sudo ~/score-env/bin/python t8b_run.py        (run again to resume)"""
import os, subprocess, sys, time
import joblib, pandas as pd
import latency_harness as H
import live_scorer as ls
import t8_run as T

ATT, WIN = "t8b_attacks.csv", "t8b_windows.csv"
MAX_LOAD, MAX_WAIT = 2.0, 120


def wait_idle():
    t0 = time.time()
    while os.getloadavg()[0] > MAX_LOAD and time.time() - t0 < MAX_WAIT:
        time.sleep(2)
    top = subprocess.run(["ps", "-eo", "pcpu,comm", "--sort=-pcpu"], capture_output=True, text=True).stdout.split("\n")[1:4]
    return {"load_start": round(os.getloadavg()[0], 2), "waited_s": round(time.time() - t0, 1),
            "top": "; ".join(" ".join(x.split()) for x in top)}


def main():
    pids = {h: H.host_pid(h) for h in ("h1", "h2", "h3")}
    for h, pid in pids.items():
        T.netem(pid, h, "")
    bundle = joblib.load("live_model.joblib")
    T.kill_tools()
    if subprocess.run(["mnexec", "-a", pids["h3"], "curl", "-s", "-m", "5", "-o", "/dev/null", "http://10.0.0.2/"]).returncode != 0:
        sys.exit("STOP: the web server on h2 does not answer. In tab 2 run:  h2 python3 -m http.server 80 > /dev/null 2>&1 &")
    done = set(pd.read_csv(ATT)["id"]) if os.path.exists(ATT) else set()
    todo = [j for j in T.plan() if j["part"] == "A" and j["id"] not in done]
    print(f"{len(todo)} runs to do, {len(done)} already done", flush=True)
    try:
        for i, job in enumerate(todo, 1):
            idle = wait_idle()
            row, wins = T.attack_run(bundle, pids["h1"], job)
            T.append(WIN, wins)
            T.append(ATT, [{**row, **idle}])      # run row written last (resume)
            print(f"[{i}/{len(todo)}] {job['id']:28s} block {row['block_s']} s   load {idle['load_start']}", flush=True)
    finally:
        ls.stop_capture()
        T.kill_tools()
        T.netem(pids["h1"], "h1", "")
        H.send(f"UNBLOCK {T.H1} t8", f"UNLIMIT {T.H1} t8")
    print("done. files:", ATT, WIN)


if __name__ == "__main__":
    main()
