# Task 6b: N1 recorded again (written 29 Dec 2026, before any recording)

## Why
The Task 6 sessions (27 Dec) were recorded with the first capture, which was found later the same week to lose most
packets sent late in each window (Task 7b).

## What is the same
Everything in n1_prereg.md: question, hypothesis, pass rule (N1 SHOWN / POOLED SUFFICIENT / MIXED), conditions,
96 sessions and their order, calibration and test split, model, scores, calibrations, decision rule, condition
estimator, intervals, analysis code (n1_analyze.py).

## What differs
- Capture: the never-stopping capture of Task 7e. Windows follow each other without a gap. The captures are
  restarted before each session.
- All data are new. No Task 6 session or flow is used in the new tables.

## Check first (n12_collect.py smoke, 4 sessions, not used in any result)
Each session must give 10 windows and at least one flow, in under 90 s. If the check fails, the script is fixed
and the change written here before the 96 sessions.

## Rules
- Recorded once. No second recording because of the result.
- Task 6 and Task 6b results are both reported, whichever way they go.
- A stopped run is resumed; only the interrupted session is recorded again.
