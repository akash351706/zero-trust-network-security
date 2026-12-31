# Task 9 rules: ablation again, on harder traffic (written 31 Dec 2026, before any recording)

## Question
Does the proposed decision logic (trust memory + evidence gate) block fewer normal hosts than simpler rules on a
bad network, and what does it cost in time to block?

## Data: new sessions only (t9_collect.py)
160 sessions = 2 network conditions x 8 traffic types x 10 repeats, in a fixed shuffled order.
- moderate: delay 200ms 40ms loss 10% (as in Task 6). severe: delay 300ms 60ms loss 20% (the Task 3 noisy link).
- normal: web, admin, backup, flash. attack: syn, udp, slowloris, scan.
- 10 windows of 2 s per session. No engine runs while recording and nothing is blocked.
- A check of 4 severe sessions runs first (not used in any result). Recorded once; a stopped run is resumed.

## Variants (all replay the same saved scores, so every comparison is paired)
| name | rule |
|---|---|
| full | zt_engine.TrustEngine (memory + gate), fed as live_scorer feeds it |
| nogate | the same without the evidence gate |
| B1 | plain Random Forest label: block on the first flow with uncalibrated p >= 0.5 |
| B2 | block on the first flow with calibrated p >= 0.5, no memory |
| B3 | Phase 1 formula, block on the first flow with T < 0.5 (as in Task 3) |
No setting is changed from the values already in the repository. Nothing is fitted on the new sessions.

## Measures
1. False-block rate: share of normal sessions with at least one block.
2. Time to block: first attack flow of the session to the end of handling of the window that blocks.
   A session never blocked gets the session length and is also counted as "never blocked".
3. Macro-F1 of the per-flow labels (normal / attack).
4. 95th percentile of time to block. The switch or cloud action is NOT run here. It is the same code for every
   variant, so it is not compared; the measured action delay of the full system is in Task 8.

## Tests
- Primary family: full against B1, B2, B3 on false-block rate (exact sign test on paired sessions) and time to
  block (Wilcoxon signed-rank on paired sessions). Six tests, Holm correction, alpha 0.05.
- Effect sizes: rate difference; median paired time difference; matched-pairs rank-biserial r.
- Intervals: 95% bootstrap over sessions (10000 resamples, seed 9).
- Macro-F1 and the 95th percentile: intervals only. full, nogate and B2 use the same labels, so their Macro-F1
  is the same by construction.
- full against nogate (the gate) is reported separately, without a claim from the test family.

## Hypotheses and pass targets
- H1: full has a lower false-block rate than each baseline (Holm-adjusted p < 0.05). If neither full nor the
  baseline blocks any normal session, that comparison is NOT TESTABLE.
- H2: median paired difference in time to block, full minus B2, is at most 2 s, and full blocks at least 90% of
  attack sessions.

## What was already known when this was written
On the Task 6b sessions (moderate network) the full engine blocked 0 of 12 normal test sessions but rate limited
2 of 12, and about 18% of attack flows passed before the block. So some normal flows can score high on a bad
network. The other variants were never run on those sessions. Those sessions are not used here.

## Limits known before the run
One VM, emulated traffic, one tester; model trained on the same hosts and tools; at most 200 flows per window are
saved; replay, not live blocking (a blocked host would stop sending).
With 80 normal sessions, H1 can pass only if about 8 or more sessions are blocked by a baseline and not by full.
