# Task 7e: the same 210 runs with a capture that never stops (written 28 Dec 2026, before any run of it)

## Why
- Task 7 capture (stopped after each window): lost most packets sent in the second half of a window (Task 7b).
- Task 7c capture (--immediate-mode): lost almost nothing, but the 3-packet exchange took about 3 times longer and
  more flows scored low (Task 7d).

## Change (live_scorer.py, capture only)
- One tcpdump per interface runs all the time, in normal mode. Windows are cut out by packet time.
- A window is handed over 1.1 s after it ends. So every decision comes about 1.1 s later than before.
- In live running and in the fast test (L2), a window starts where the last one ended. In the pattern tests each
  window starts when it is asked for, as before. The test harness adds no 1.1 s to its short quiet windows,
  because nothing is sent in them.
- No engine constant, threshold, model or test pattern is changed.
- In the fast test the harness keeps taking windows until one ends after the sender has finished (before, the
  last window taken already reached that far).

## Check first (n11_check.py, new data). The long run starts only if all three pass
1. A stream of 1200 SYN packets over 60 s: at least 98% are found in the windows.
2. 100 single flows: at most 8% score p < 0.5.
3. The same flows: median Flow Duration at most 100 microseconds.
If the check fails, the long run is not started, the Task 7c capture stays, and work moves to Task 8.

## Predictions and pass rules for the long run
- Pattern tests: unchanged (n7_predictions.csv, n7_predictions_measured.csv, rules in task7_prereg.md).
- Fast test leak: 5 flows/s x (2 + 1.1 + 0.03 + 0.1) s = 16.2 flows (before: 10.65), same 25% tolerance.
- Hypothesis F: at least 95% of the flows sent in the fast test reach the scorer.
- Hypothesis G: at most 20% of single-flow windows have p < 0.5 (Task 7: 19%, Task 7c: 53%).

## Rules
- This is the third run of the same test patterns. All three sets of results are reported, pass or fail.
- This is the last capture change before Task 8, whatever the result.
- All runs are kept, damaged ones too. A stopped run is resumed, not repeated.
