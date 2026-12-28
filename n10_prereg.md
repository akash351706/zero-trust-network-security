# Task 7d: does --immediate-mode change the score? (written 28 Dec 2026, before this diagnostic was run)

## Why
After the capture fix, 53% of single-flow windows scored p < 0.5, against 19% before (results_part23_rerun.txt).
In Task 7b the 6 flows that took 600 microseconds or more all scored below 0.5.

## Method
200 single SYN flows, one per 2 s window, sent at 0.5 s. Harness packet counters on for all of them.
Blocks of 10 alternate between capture with --immediate-mode and without it. Every feature and the score are saved.

## Hypotheses
- D: the share with p < 0.5 is at least 10 percentage points higher with --immediate-mode.
- E: the share with Flow Duration of 600 microseconds or more is at least 10 points higher with --immediate-mode.

## Rules
- Diagnostic only: no trust decision, no blocking, no earlier result is replaced.
- No constant, threshold or model is changed by this test.
- If D is not supported, the cause stays listed as unknown.
- Any later change to the capture gets its own rules before new runs, and earlier results stay reported.
