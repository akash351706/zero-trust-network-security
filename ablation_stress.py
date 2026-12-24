"""E8 scenario 2: a NORMAL host (h3) under bad network conditions. Counts false RATELIMIT / BLOCK per decision variant.
Needs: scorer STOPPED, Mininet running with a web server on h2 started from the repo folder
(h2 python3 -m http.server 80 > /dev/null 2>&1 &), controller running.
Usage:  sudo ~/score-env/bin/python ablation_stress.py VARIANT [trials=N] [dur=S] [debug]
        VARIANT = full | nogate | threshold     (defaults: trials=5, dur=40)
Conditions are fixed here, before any result was seen, and are not tuned:
  C0 clean (no impairment); C2 moderate: delay 80ms 20ms, loss 2%; C3 severe: delay 200ms 80ms, loss 8%.
The impairment is applied to h3's own link. The benign traffic is random web requests (same seed for every variant).
Results: ablation_stress_VARIANT_trials.csv and ablation_stress_VARIANT_windows.csv"""
import csv, os, subprocess, sys, tempfile, time
from subprocess import DEVNULL
import joblib
import latency_harness as H
import live_scorer as ls
import ablation_engines as A

variant = sys.argv[1]
assert variant in ("full", "nogate", "threshold"), "variant must be full, nogate or threshold"
args = sys.argv[2:]
trials = int(next((a.split("=")[1] for a in args if a.startswith("trials=")), 5))
dur = int(next((a.split("=")[1] for a in args if a.startswith("dur=")), 40))
debug = "debug" in args
Engine = {"full": H.TrustEngine, "nogate": A.NoGateEngine, "threshold": A.ThresholdEngine}[variant]

IP, DEV, COOL = "10.0.0.3", "h3-eth0", 8
CONDS = {"C0": None, "C2": "delay 80ms 20ms loss 2%", "C3": "delay 200ms 80ms loss 8%"}
GEN = "/tmp/zt_benign_h3.py"
BENIGN = '''import random, sys, time, urllib.request
dur, seed = float(sys.argv[1]), int(sys.argv[2]); random.seed(seed)
end = time.time() + dur
pages = ["", "zt_engine.py", "live_scorer.py", "latency_harness.py", "extract_flows.py", "latency_windows_v3.csv"]
while time.time() < end:
    try: urllib.request.urlopen("http://10.0.0.2/" + random.choice(pages), timeout=5).read()
    except Exception: pass
    time.sleep(random.expovariate(1.0 / random.uniform(0.3, 2.0)))
'''


def tc(pid, verb, spec=""):
    cmd = ["mnexec", "-a", pid, "tc", "qdisc", verb, "dev", DEV, "root"] + (["netem"] + spec.split() if verb == "add" else [])
    subprocess.call(cmd, stdout=DEVNULL, stderr=DEVNULL)


def one_trial(bundle, spec, i, pid):
    ls.WINDOW = 2
    engine = Engine()
    if spec:
        tc(pid, "add", spec)
    proc = subprocess.Popen(["mnexec", "-a", pid, "python3", GEN, str(dur + 6), str(1000 + i)], stdout=DEVNULL, stderr=DEVNULL)
    m0 = time.monotonic()
    wins = []
    while time.monotonic() - m0 < dur:
        with tempfile.TemporaryDirectory() as td:
            files = ls.capture(td)
            df = ls.read_flows(files)
            ls.process_window(bundle, engine, df)
        st = ls.STATS.get(IP, {})
        w = {"win": len(wins) + 1, "t_s": round(time.monotonic() - m0, 2), "flows": st.get("flows", 0),
             "strong": st.get("strong", 0), "max_p": st.get("max_p", 0.0), "Te": st.get("Te", 1.0), "state": st.get("state", "")}
        wins.append(w)
        if debug:
            print(f"      win {w['win']:2d} t={w['t_s']:5.1f}s flows={w['flows']:3d} strong={w['strong']:3d} max_p={w['max_p']:.2f} Te={w['Te']:.2f} {w['state']}", flush=True)
    proc.terminate()
    subprocess.call(["pkill", "-f", "zt_benign_h3"], stdout=DEVNULL, stderr=DEVNULL)
    if spec:
        tc(pid, "del")
    H.send(f"UNBLOCK {IP} harness", f"UNLIMIT {IP} harness")
    time.sleep(COOL)
    return wins


def main():
    with open(GEN, "w") as f:
        f.write(BENIGN)
    bundle = joblib.load("live_model.joblib")
    pid = H.host_pid("h3")
    print("STRESS VARIANT:", variant, " h3 pid:", pid, " trials per condition:", trials, " seconds per trial:", dur, flush=True)
    H.send(f"UNBLOCK {IP} harness", f"UNLIMIT {IP} harness")
    time.sleep(2)
    trows, wrows = [], []
    for cond, spec in CONDS.items():
        for i in range(1, trials + 1):
            wins = one_trial(bundle, spec, i, pid)
            states = [w["state"] for w in wins]
            nonok = [w for w in wins if w["state"] in ("limited", "blocked")]
            row = {"variant": variant, "cond": cond, "trial": i, "seed": 1000 + i, "dur_s": dur, "windows": len(wins),
                   "flows": sum(w["flows"] for w in wins), "strong": sum(w["strong"] for w in wins),
                   "max_p": max([w["max_p"] for w in wins] + [0.0]), "min_Te": min([w["Te"] for w in wins] + [1.0]),
                   "win_limited": states.count("limited"), "win_blocked": states.count("blocked"),
                   "first_action_s": nonok[0]["t_s"] if nonok else ""}
            trows.append(row)
            for w in wins:
                wrows.append({"variant": variant, "cond": cond, "trial": i, **w})
            print(f"  {cond} trial {i}: flows={row['flows']:3d} strong={row['strong']:3d} max_p={row['max_p']:.2f} "
                  f"min_Te={row['min_Te']:.2f} limited_windows={row['win_limited']} blocked_windows={row['win_blocked']}", flush=True)
    for path, rows in (("ablation_stress_%s_trials.csv" % variant, trows), ("ablation_stress_%s_windows.csv" % variant, wrows)):
        new = not os.path.exists(path)
        with open(path, "a", newline="") as f:
            wr = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            if new:
                wr.writeheader()
            wr.writerows(rows)
    print("\nSUMMARY (false actions against a normal host)")
    print(f"{'cond':5} {'trials':>6} {'any_limit_or_block':>19} {'any_block':>9} {'max_p':>6}")
    for cond in CONDS:
        r = [x for x in trows if x["cond"] == cond]
        anyl = sum(1 for x in r if x["win_limited"] + x["win_blocked"] > 0)
        anyb = sum(1 for x in r if x["win_blocked"] > 0)
        print(f"{cond:5} {len(r):6d} {anyl:19d} {anyb:9d} {max(x['max_p'] for x in r):6.2f}")
    print("\nsaved to ablation_stress_%s_trials.csv and ablation_stress_%s_windows.csv" % (variant, variant))


if __name__ == "__main__":
    main()
