import argparse, subprocess, sys, time
from pathlib import Path

DURATION = {"benign": 40, "synflood": 60, "httpflood": 60, "ddos": 60, "portscan": 60, "slowloris": 60}
ap = argparse.ArgumentParser()
ap.add_argument("--reps", type=int, default=2, help="sessions per scenario")
ap.add_argument("--only", default="", help="comma list of scenarios, e.g. benign,portscan")
a = ap.parse_args()
scenarios = [s for s in DURATION if not a.only or s in a.only.split(",")]
jobs = [(s, r) for r in range(1, a.reps + 1) for s in scenarios]
todo = [(s, r) for s, r in jobs if not (Path("sessions") / f"{s}_{r:02d}" / "session.json").exists()]
total_s = sum(DURATION[s] + 6 for s, _ in todo)
print(f"{len(todo)} sessions to run, about {total_s / 60:.0f} minutes. Press Ctrl+C to stop; run again to resume.")
t0 = time.time()
for i, (s, r) in enumerate(todo, 1):
    out = Path("sessions") / f"{s}_{r:02d}"
    print(f"[{i}/{len(todo)}] {s} #{r} ...", flush=True)
    res = subprocess.run([sys.executable, "testbed_session.py", "--scenario", s, "--duration", str(DURATION[s]), "--out", str(out)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ok = (out / "session.json").exists()
    print("   ", "ok" if ok else "FAILED", "|", (res.stdout.strip().splitlines() or [""])[-1][:110], flush=True)
    if not ok: print(res.stdout[-600:])
    subprocess.run(["mn", "-c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
print(f"Done in {(time.time() - t0) / 60:.1f} minutes. Sessions folder: {len(list(Path('sessions').glob('*/session.json')))} finished sessions.")