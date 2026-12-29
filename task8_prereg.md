# Task 8 rules: E4, E5, E6 (written 29 Dec 2026, before any Task 8 run)

Live model, engine constants and capture (Task 7e, never-stopping, 1.1 s hand-over) are not changed.
SDN runs: t8_run.py. AWS runs: a separate script, written and committed before those runs.
Every run that is made is kept and reported.

## Attack timing (E4, E5, E6)
Capture windows run continuously. The attack starts at a random moment inside a window (seed = run name),
as a real attack would not start exactly on a window edge. A run ends at the first BLOCK or after 45 s.

## E4: predicted against measured delay (sequential model)
- Runs: SYN flood, UDP flood, slowloris, port scan; windows of 2 s and 1 s; 20 runs each; clean network.
- Model: done(i) = max(window end(i) + 1.1 s, done(i-1)) + a + b * flows(i). Time to decision = done(k) - attack start.
  The number of windows k and the flow counts are taken from the run; the model does not predict them.
- a, b are fitted on odd-numbered runs only and tested on even-numbered runs.
- Pass: median absolute error on the test runs is at most 0.5 s. The maximum error is also reported.

## E5: action delay
- Target (from the plan, unchanged): 95% of blocks within 2 s of the attack start.
- SDN: attack start to the BLOCK line in the controller audit log (same runs as E4).
- Expectation, stated in advance: the target will be missed, because a window plus the 1.1 s hand-over
  is already longer than 2 s for many attack start moments.
- AWS (later script): 20 live SYN-flood runs with a warm Lambda (attack start to Lambda answer), and 20 cold
  against 20 warm direct calls of the same function. Cold is forced by changing an unused environment variable.
  A cold end-to-end figure is warm end-to-end plus (median cold call - median warm call), labelled as computed.

## Shorter window: effect on false alarms
- 50 normal sessions of 40 s from h3: web, flash crowd, admin scan, large backup, noisy poor network; 10 each.
- Each session is captured once and cut both into 2 s and into 1 s windows (paired comparison), with a fresh
  trust engine for each.
- Report sessions with any rate limit and any block, per type and window length.
- Question: does the 1 s window give more false rate limits or blocks than the 2 s window? "More" means a higher
  count of sessions. Task 3 gives no reliable expectation, because it used the first capture.

## E6: delay, jitter, loss one at a time (2 s window)
- Set with tc netem on the sending host only (queue limit left at its default of 1000 packets).
- Levels: clean; delay 50, 100, 200 ms; delay 100 ms with jitter 20 or 40 ms (compare with delay 100 ms);
  loss 1, 5, 10%.
- Attacks: SYN flood and slowloris, 10 runs each per level. Normal: web and flash crowd, 5 sessions each per
  level (clean sessions come from the 50 above, first 5 of each). Order of runs is shuffled with a fixed seed.
- A level counts as harmful if an attack is not blocked in some run, or the median time to block rises by more
  than 1 s over clean, or more normal sessions are limited or blocked than on the clean network.

## Capture and processing stalls (limited effort)
Count windows whose processing took more than 1 s, with flow counts and load. No further search for the cause
in this task; if it stays unexplained it is listed as a limit.
