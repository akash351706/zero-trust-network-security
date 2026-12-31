# Speed changes, stage A: rules (written 31 Dec 2026, before any run of the new code on the testbed)

Status before: E5 (95% of blocks within 2 s) MISSED in Task 8 and 8b. That result is locked (tag v2.0-experiments)
and is not replaced. The 2 s target is not changed.

## Where the time goes (from the Task 8b files)
- The scorer waits a fixed 1.1 s after every window, because tcpdump hands packets over up to 1 s late.
  Checked on a Linux loopback (not the testbed VM): tcpdump median 0.49 s, max 1.00 s; ztcap.py median 0.05 s,
  max 0.10 s (60 packets each).
- Processing above 1 s still happens in large floods (longest 5.36 s).
- With 2 s windows the median block took 3.76 s, with 1 s windows 2.81 s.

## Changes (fast_scorer.py, ztcap.py; live_scorer.py and zt_engine.py are not edited)
1. Capture hands packets over every 0.1 s; wait after a window 0.25 s instead of 1.1 s.
2. 1 s windows. A recovery step is still taken only once per 2 s without evidence, so recovery in seconds is the same.
3. At most 500 flows per source per window are measured and scored, evenly spread over the window.
Model, thresholds, gate and trust constants are not changed. No model is retrained in stage A.
Note: the 20-entry gate now gets one entry per scored flow or per 2 quiet seconds, as before.

## Method (speed_run.py), all in one session on the VM
A. Capture check: 200 single SYN flows, blocks of 10 alternating between the old and the new capture, 2 s windows.
B. Timing: 4 attacks x 20 runs x 2 settings (current, fast) = 160 runs in one random order, load rule as Task 8b.
C. Normal traffic: 5 types x 10 sessions, each captured once (tcpdump) and judged offline by both settings.

## Hypothesis and pass rules (analysis: speed_analyze.py, written before the runs)
- H1: median time from attack start to BLOCK with the fast settings is at least 1.0 s lower than with the current
  settings, and the 95% bootstrap interval of the difference is above 0.
- E5 (unchanged target): 95% of blocks within 2 s. EXPECTED TO BE MISSED: arithmetic on Task 8b data (1 s windows
  minus 0.9 s) gives about 54% within 2 s; slow attacks (slowloris) stay well above 2 s.
- G1: fast settings block at least as many attacks as current.
- G2: fast settings limit or block no more normal sessions than current.
- G3: share of single SYN flows with p < 0.5 is not more than 10 points higher with the new capture.
- G4: 95% of windows are processed within 0.5 s with the fast settings.
The fast settings are adopted only if H1 and G1 to G4 all pass. Every run is kept and reported.

## Limits known before the runs
- Normal sessions in part C are captured with tcpdump, so part C tests windows, cap and engine, not the new capture.
- The flow cap changes how many weak flows are fed when fewer than 1 in 10 of a source's flows score high.
- With 1 s windows a long connection is cut into shorter pieces than the model saw in Task 8's 2 s windows.

## Check of the code before any testbed run (31 Dec)
speed_run.py was run end to end, with few runs, on a stand-in network (Linux namespaces and a bridge, not Mininet).
Its numbers are not results and are not kept. One fault was found and fixed: ztcap.py did not stop on a silent link,
so the run crashed at a capture restart. After the fix the loopback check gave the same delays as above and the
program stopped within 0.1 s. Packets the kernel drops are logged in ztcap_stats.log (no pass rule on this).

## Later stages, with their own rules before any run
Stage B: slow attacks on a delayed network (add delayed slowloris to training, test on new recordings).
Stage C: AWS cold start (keep the Lambda warm).
