# Gate-only replay (exploratory, written 2 Jan 2027 BEFORE running)

Added after the Task 9 results were known, so it is exploratory and not part of the pre-set analysis.

Rule B4 "gate only, no trust memory": block a source at the first update where at least 3 of its last 20 scores
have calibrated p >= 0.9 (same K, W and p level as the proposed engine). No trust value, no rate limit.

Data: the saved Task 9 flows (t9_flows.csv.gz), same feeding as t9_analyze.py. Nothing is tuned.

Expected before the run: B4 blocks all 80 attack sessions, not later than the proposed engine, and its number of
blocked normal sessions does not differ from the proposed engine (0 of 80) by the exact sign test (p > 0.05).
The result is reported whatever it is.
