# Task 3 collection notes, 26 Dec 2026

Written before any replay or decision result was produced from these recordings.

## First recording
- flash: 10 runs, 387 to 2167 flows per run. The cause of this spread is not known.
- admin: 10 runs, about 5 flows per run, one run with 0. Generator defect: each nmap scan did a DNS lookup.
  Measured on h3 with no added delay: 13.07 s per scan, 0.15 s with `-n`. The script intended a scan about every 4 s.
- backup: 10 runs, 18 to 21 flows per run.
- noisy: stopped by hand after about 7 runs. About an hour passed with little progress; the laptop probably slept
  (student's recollection, not verified). A manual nmap scan from h3 at about 20:53 also went into one noisy run.

## What was done
- admin and noisy rows moved to `hard_flows_rejected_v1.csv` (kept, not used in results).
- flash and backup rows kept in `hard_flows.csv`.
- `hard_collect.py`: added `-n` to the nmap call. No other change to traffic, runs or durations.
- admin and noisy are recorded again, 10 runs each.

## Differences from task3_prereg.md in how the traffic was made
- flash: 20 Python threads requesting pages for 20 s (not curl/ab).
- backup: repeated download of a 100 MB file at 4 MB/s with curl, 40 s per run (not one 60 s wget transfer).
- noisy: Python request loop (not a curl loop). Runs are 40 s.
- The live confirmation for a subset of runs has NOT been done. Only the offline replay is planned so far.

## Change to hard_replay.py before any replay was run
Made to match task3_prereg.md: the Step 0 check is reported per traffic type; Holm correction is across the 4 types
(one family per baseline, before it was one family of 8); Wilson intervals are also given per type.
