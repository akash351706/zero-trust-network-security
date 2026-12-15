"""Record labelled flows exactly the way the live scorer sees them.
Run in the VM:   sudo ~/score-env/bin/python record_live.py LABEL SECONDS
   LABEL = Benign or Attack,  SECONDS = how long to record
Flows are appended to live_flows.csv (columns: the 79 features + SrcIP, DstIP, SrcPort, Time, Label, Run)."""
import os, sys, tempfile, time
import pandas as pd
from live_scorer import capture, read_flows

if len(sys.argv) != 3 or sys.argv[1] not in ("Benign", "Attack"):
    raise SystemExit("usage: record_live.py Benign|Attack SECONDS")
label, secs = sys.argv[1], int(sys.argv[2])
run = f"{label}-{time.strftime('%H%M%S')}"
out = "live_flows.csv"
end = time.time() + secs
total = 0
print(f"recording {label} for {secs}s  (run {run})", flush=True)
while time.time() < end:
    with tempfile.TemporaryDirectory() as td:
        df = read_flows(capture(td))
    if len(df):
        df["Label"], df["Run"] = label, run
        df.to_csv(out, mode="a", header=not os.path.exists(out), index=False)
        total += len(df)
    print(time.strftime("%H:%M:%S"), "flows this window:", len(df), " total:", total, flush=True)
print("done. saved to", out)