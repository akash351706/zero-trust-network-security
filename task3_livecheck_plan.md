# Task 3 - live check of a subset (written 26 Dec 2026, BEFORE the live runs)

task3_prereg.md asked for offline replay plus live confirmation for a subset.
The replay verdict (results_part16_task3.txt, commit 251ed90) is NOT TESTABLE.

## Runs
One run of each type (flash, admin, backup, noisy), hard_collect.py TYPE runs=1,
with live_scorer.py (full engine) running at the same time.
Flows of these runs are saved as task3_live_flows.csv, apart from the replay data.

## Expected, stated before the runs
For 10.0.0.3, no RATELIMIT and no BLOCK in any window of scorer_log.csv.
If any action appears, it is reported as a disagreement with the replay and is kept.

## What this can and cannot show
It checks that live decisions agree with the replay. It does not test whether the engine helps.
