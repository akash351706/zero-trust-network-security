# Second dataset check: CSE-CIC-IDS2018 (fixed before the data was opened, 2 January 2027)

## What is used
Processed flow CSVs of two days: Thursday 15-02-2018 (DoS GoldenEye, DoS Slowloris, benign) and
Wednesday 21-02-2018 (DDoS HOIC, DDoS LOIC-UDP, benign). Chosen because these attack types are the closest to ours.
Friday 16-02 is left out. All flows of the two files are used, after dropping rows with missing or infinite values
and repeated header rows. Features: the 79 CICFlowMeter-style features the testbed model uses, matched by name.
A feature that cannot be matched is listed in the results and set to 0.

## What can and cannot be tested
These files give no source address for these days, so the trust memory, the evidence gate and blocking are NOT tested.
Only the per-flow detector is tested. There are no port scan flows.

## Test A: transfer (no training on 2018)
A1: the testbed model (live_model.joblib, unchanged) scores every 2018 flow.
A2: the same model recipe trained only on the CICIDS2017 training split scores every 2018 flow.
Pass target for "transfers": AUROC at least 0.90 AND benign flows flagged at p >= 0.5 at most 1%.
Expectation: A1 fails (CICIDS2017 to testbed gave AUROC 0.5875). A2 is unknown.

## Test B: does the calibration finding repeat inside 2018?
Split, per day and per label, in time order: first 60% train, next 20% calibration, last 20% test,
with up to 100 flows dropped at each boundary (same rule as part2_split.py).
Model: random forest, 100 trees, depth 12, min leaf 3, balanced, at most 40,000 training flows per label, seed 42.
Isolation Forest (100 trees, seed 42) fitted on benign training flows.
Compared on the same test flows:
  RAW  = random forest attack probability, flag at >= 0.5
  CAL  = the same after isotonic calibration on the calibration part, flag at >= 0.5
  B3   = 0.55 * RAW + 0.40 * sigmoid(isolation score) + 0.05 * 0, flag at >= 0.5 (Phase 1 formula, as in b3_cicids.py)
Also reported: flags at >= 0.9 (the gate level), Brier score, AUROC, detection per attack type.
H1: CAL flags a smaller share of benign flows than B3, and detects at most 1 percentage point fewer attack flows.
H1 passes only if both hold and the 95% interval of the benign difference (bootstrap over flows) excludes 0.
A tie is possible, because flows inside one day are usually easy to separate; a tie or a loss is reported as it is.

## Limits known in advance
Flows of one session are not independent, so intervals are optimistic. CSE-CIC-IDS2018 has reported labelling and
flow-construction errors (Liu et al. 2022); the files are used as published, not corrected.
One run, one seed. No setting is changed after seeing test results.
