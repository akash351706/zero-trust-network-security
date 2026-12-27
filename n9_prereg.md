# Task 7c: Task 7 again with the capture fix (written 27 Dec 2026, before the fix was run)

## Why
Task 7b (results_part22_diag.txt): the 2 s capture kept 13% of packets sent 1.25 to 1.75 s after it started, and
100% with --immediate-mode. All live runs, Task 7 included, had this fault.

## The only change
live_scorer.py: the tcpdump command in capture() gets --immediate-mode. No engine constant, threshold, model or
test pattern is changed.

## Runs
The same 210 runs as Task 7, in the same order (n9_live.py). Task 7 files stay as they are.

## Predictions and pass rules
- Unchanged from Task 7: n7_predictions.csv, n7_predictions_measured.csv and the rules in task7_prereg.md.
  Those predictions assume that the scorer sees the flows that are sent.
- New hypothesis C: in the fast test (L2) at least 85% of the sent flows reach the scorer (Task 7: 1222 of 2400,
  51%).
- No new hypothesis about low scores. Their cause is unknown.

## Rules
- All runs are kept, damaged ones too. A stopped run is resumed, not repeated.
- Results are reported before and after the fix, pass or fail. Failed tests are not rerun to get a better result.
