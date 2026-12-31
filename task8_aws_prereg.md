# Task 8, AWS part of E5: run details (written 31 Dec 2026, before any of these runs)

The rules in task8_prereg.md are unchanged. This note fixes what they left open. Script: t8aws_run.py.

- Target (unchanged): 95% of blocks within 2 s of the attack start.
- Live runs: 20 SYN floods from h1, inside Mininet only. Same model, engine and capture as Task 8, 2 s windows,
  the same load rule as task8b_prereg.md. aws_bridge.py maps 10.0.0.1 to 10.20.1.50. No flood reaches AWS.
- Measured per run: attack start to the first successful Lambda answer for the block, read from the bridge log
  (VM clock for both). A run without an answer counts as late.
- Direct calls: 20 pairs. Before each pair an unused variable (COLD) is changed, then "block" is called (cold),
  "unblock", "block" again (warm), "unblock". Call time is measured at the caller.
- A cold call is checked with the Lambda log line "Init Duration". Calls without it are reported and kept.
- Cold end-to-end = warm live time + (median cold call - median warm call). It is computed, not measured.
- No EC2 instance is needed or started: only the Lambda call is timed, not the effect on traffic (that was Task 5).
- Every run and call is kept. The variables are put back as they were after the direct calls.
- FAULT must not be "fail" or "delay" (the function ignores any other value). Changed 31 Dec before any call: the
  first version stopped on any non-empty value and stopped on the first try without making a call.
