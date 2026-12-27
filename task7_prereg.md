# Task 7 rules: live test of N2 and N3 (written 27 Dec 2026, before the grid search and before any live run)

## Scores and definitions
- One "step" = one score fed to the trust engine. A 2 s window with attack flows (p >= 0.5) feeds those
  flows; a window with none feeds one recovery step (p = 0).
- Predictions use attack p = 0.99 and recovery p = 0 (measured values from results_part14_n3.txt).
- f* = largest share of attack steps found that is never blocked (formula as guide, pattern search as limit).

## N2 design (offline)
- Grid: k {1,2,3,4,5}, W {10,20,40}, block threshold {0.2,0.3,0.4,0.5}, lambda_down {0.5,0.7,0.85,0.95},
  lambda_up {0.95,0.98}.
- Data: CICIDS2017 validation split only (p_cal). The test split is not used.
- False-block replay: per source, flows with p >= 0.5 in time order, no recovery steps (timestamps are too coarse
  to rebuild 2 s windows). This gives more blocking than live, so it is an upper estimate.
- Benign source = less than half of its flows are attacks.
- Budgets (my choice, the guide has not agreed them): at most 0.1% of benign sources wrongly blocked,
  and f* <= 0.10.
- Choose: smallest burst leak (attack steps before the block, sustained attack); then smallest f*; then fewest
  wrongly blocked sources; then closest to the current engine.
- If no setting meets both budgets, say so and report the trade-off.

## Policies compared live
- Current: lambda 0.85/0.98, k 3, W 20, threshold 0.4.
- P0 (fixed default): lambda 0.5/0.95, k 3, W 20, threshold 0.4.
- N2: the setting chosen above.
- B2: block the source on its first flow with p >= 0.5; no trust state.

## Live tests (Mininet SDN path only, attacker h1, victim h2)
- Leak = SYN packets from h1 that arrive at h2 (captured on the victim port).
- L1 paced: one SYN flow per window until blocked (15 windows at most). 10 runs per policy.
- L2 fast: 5 SYN flows per second for 12 s, windows running freely. 10 runs per policy.
  Predicted leak = 5 x (2 s window + median measured processing time + 0.1 s controller poll).
- N3 patterns on the current engine, sender synchronised with the windows (the attacker's best case):
  (a) best never-blocked pattern from the search, engine state preloaded with its steady state: predicted not blocked;
  (b) a pattern with a higher share: predicted blocked at a stated step;
  (c) low-and-slow: one attack flow every r windows, at the limit and just above it;
  (d) boiling frog: the gap between attack flows shrinks in stages: predicted block step.
- Every prediction is computed with the real engine code and saved before the live run.

## Pass targets (soft, from plan v5)
- L1: measured leak within 1 flow of predicted in at least 80% of runs.
- L2: median measured leak within 25% of predicted.
- N3: predicted "not blocked" patterns stay unblocked and predicted "blocked" patterns are blocked within
  1 step of the predicted step, each in at least 80% of runs.
- N2: both budgets met in at least 90% of live runs (false blocks checked by replay on the testbed benign
  sessions from Task 6).

## Limits known before running
- One VM, one attacker, SYN flows only. A synchronised sender knows the window timing.
- CICIDS scores and testbed scores come from different models; the design uses the first, the live test the second.
- A negative or partial result is reported as it is. Nothing is retuned after the live runs.

## Additions on 27 Dec 2026, after the grid search and before any live run

### What the grid search gave (n7_design.py, n7_design_grid.csv)
- CICIDS2017 validation split: 562170 flows, 7647 benign sources, of which only 14 have any flow with p >= 0.5.
- 480 settings. NONE meets both budgets. The false-block budget allows 7 sources; with f* <= 0.10 the lowest
  count found is 11, and within the false-block budget the lowest f* is 0.6.

### How N2 was then chosen (EXPLORATORY, decided after seeing the grid)
- Relaxed rule: no more wrongly blocked sources than the current engine (11), then the same ordering as above.
- N2 = k 1, W 20, threshold 0.5, lambda_down 0.5, lambda_up 0.98.
- Offline: blocked on attack flow 2 (current engine: flow 6); f* 0.0051 (current 0.125); 11 sources wrongly
  blocked (same as current); B2 wrongly blocks 14.
- Replay of the 48 Task 6 testbed benign sessions: current 0, P0 0, N2 0, B2 1 blocked (clean-flash-03).
  Only 1 of 4364 benign flows there has p >= 0.5, so this check is weak.
- The false-block budget of 0.1% stays MISSED (0.14%). N2 is not claimed to meet the v5 budgets.

### Attack score used for predictions (changed)
- Main prediction uses p = 1.0, the median calibrated score of clean SYN attack flows of this live model on this
  testbed (Task 6 data: 93% of them score 1.0). p = 0.99, the value used in Task 1, is also saved.
- Second prediction: each attack flow draws its score from those Task 6 flows (2000 repeats).
- The best never-blocked pattern was searched again at p = 1.0: 6 attacks in 44 windows (share 0.136).
  Search limit 0.136, formula limit 0.125 (at p = 0.99: search 0.140, 16 in 114).
  Call: n3_frontier.search_gaps('block', 0.0, 1.0, k=3, w=20), default counts, iterations and seeds.

### Live tests (final list, all 10 runs, predictions in n7_predictions.csv)
- L1 and L2 for all four policies. L2 predicted leak is about 10.6 flows for ALL policies: one 2 s window at
  5 flows per second already holds more flows than any policy needs to block.
- burst5 (not blocked) and burst6 (blocked) in one window, current engine.
- Best pattern (current engine, steady state preloaded).
- Low-and-slow: gap 7 (all four policies; current predicted not blocked), gaps 6 and 5 (current).
- Boiling frog: all four policies.
- The smoke run is only a check of the set-up and is not a result.
- Pass rules are unchanged and are applied to the p = 1.0 prediction.

## Addition on 27 Dec 2026, after the smoke run and before the full run

### What the smoke run showed (n7_smoke_runs.csv, n7_smoke_steps.csv; 4 runs, not results)
- burst5, L2 and B2 behaved as predicted (L2 leak 11, predicted about 10.6).
- L1 with the current engine blocked on flow 9, predicted flow 6. All 9 flows were captured (1 per window), but
  their calibrated scores were 0.30, 1.0, 0.50, 1.0, 0.28, 0.86, 1.0, 1.0, 1.0. So the assumption p = 1.0 does
  not hold for single spaced flows. The cause is not yet tested.

### What is added
- Before the full run, measure the score of single spaced SYN flows (n7_pscore.py, 200 flows: 100 in back-to-back
  windows, 100 after 7 quiet windows). This measures the detector only; no trust decision, no blocking.
- A third prediction draws scores from that measurement (back-to-back for L1; after-quiet for gap, frog and best
  patterns; bursts and L2 keep the earlier predictions). It is saved and committed before the full run.
- The p = 1.0 prediction and the pass rules are NOT changed. A miss against them is reported as a miss.
- This third prediction was added after seeing the smoke run, and is labelled so wherever it is used.

## Measurement result, before the full run (n7_pscore.csv, n7_predictions_measured.csv)
- 200 single spaced SYN flows, all captured. Back-to-back windows: 95% p >= 0.9, 3% 0.5-0.9, 2% below 0.5.
  After 7 quiet windows: 98%, 2%, 0%.
- UNEXPLAINED: the smoke run had 4 of 9 such flows below 0.9, far more than this measurement gives. One known
  difference: the smoke run also had the two packet counters running. This has not been tested.
- Every test run records its flow scores (n7_steps.csv), so the difference will be checked against the full run.
- Third prediction from this measurement: n7_predictions_measured.csv.
