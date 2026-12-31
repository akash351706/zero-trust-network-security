# Unblock (re-admission) time: rules (written 31 Dec 2026, before the runs)

## Question
After an attack stops, how long until the live system lets the host back, and does the host then reach the server?

## Method (unblock_run.py), current settings (live_scorer.py, zt_engine.py, 2 s windows), no change to any setting
10 runs on the testbed: 5 SYN floods and 5 UDP floods from h1, random order (seed 6), each flood lasting 10 s.
The scorer keeps running until h1 is fully normal again, or 240 s after the flood ends.
Recorded: time of BLOCK, UNBLOCK (back with a speed limit) and UNLIMIT (fully normal) from the controller's audit log;
whether the switch had a drop rule for h1 while blocked; whether h1 reaches the web server afterwards; every window.

## Prediction (arithmetic on zt_engine.py with 2 s windows, not a measurement)
From a very low trust value, unblock needs 46 windows without evidence (92 s) and fully normal needs 60 (120 s).
Adding the wait and processing of the last windows: UNBLOCK 92 to 96 s and fully normal 120 to 124 s after the flood ends.

## Pass rules (analysis: unblock_analyze.py, written before the runs)
- R1: all 10 runs are blocked, then unblocked, and h1 reaches the web server afterwards.
- R2: median time from flood end to UNBLOCK lies within 87 to 101 s.
- R3: median time from flood end to fully normal lies within 115 to 129 s.
Every run is kept and reported.

## Limits known before the runs
Only flood attacks, which stop completely. An attacker that keeps sending stays blocked; a slow attack that pauses
may be unblocked (seen with slowloris, results_part7_unseen_attacks.txt). One host, one VM.

## Check of the code before the testbed runs (31 Dec)
unblock_run.py and unblock_analyze.py were practised with one run on a stand-in network (Linux namespaces and a
bridge, not Mininet, no real controller). That number is not a result and is not kept. One fault was fixed: the script
stopped when the ovs-ofctl program was missing.
