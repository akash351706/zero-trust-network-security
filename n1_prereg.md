# Task 6 (full N1): rules written before any recording, 27 Dec 2026

## Question and pass target
Does a network condition (delay and loss) break one fixed calibration, and does choosing the calibration by
estimated condition (C2) repair it?

Hypothesis: in the moderate condition, C0 and/or C1 miss the coverage target in at least one class, and C2 does not.

Verdict, at alpha = 0.05 (target coverage 0.95), on TEST sessions only:
- N1 SHOWN: C0 or C1 has a cell (condition x class) whose 95% interval lies wholly below 0.95, AND C2 has coverage
  of at least 0.92 in all four cells, AND C2 has no more false-blocked benign sessions than C1.
- POOLED SUFFICIENT: neither C0 nor C1 has such a cell (impairment did not harm calibration on this testbed).
- MIXED: anything else, reported as it is.

## Conditions (fixed)
- clean: no netem.
- moderate: tc netem delay 200ms 40ms loss 10% on the sending host (h3 benign, h1 attack). This differs from the
  settings the live model was trained with (100/20/5 and 300/60/20).

## Sessions
96 sessions, 10 capture windows of 2 s each, order shuffled with seed 0.
Per condition: benign 24 = web 12, admin 4, backup 4, flash 4. Attack 24 = SYN flood 6, UDP flood 6, slowloris 6,
port scan 6. Odd-numbered sessions of each type are CALIBRATION, even-numbered are TEST. So 12 + 12 per class and
condition. At least 20 sessions per class already existed in data_testbed/flows.csv.gz (Benign 122, DoS 61,
DDoS 20, PortScan 20).
A short check run of 4 sessions (files n1_smoke_*) only tests that the script works. It is not used in any result.

Changed after the check run, before any recording: web = one request, then a pause of 0.1 to 0.5 s (the first setting
gave only 5 web flows in the clean and 10 in the moderate check session).
Seen in the check run: two moderate web windows had a handshake time near 400 ms where about 200 ms was expected
(cause not known). The port scan session had 1 handshake in 10 windows, so C2 will mostly fall back there.

## Flows
At most 200 flows per window are saved, evenly spaced in time (total counts are recorded). For calibration,
coverage and set size at most 200 flows per session, evenly spaced. If a class x condition calibration set has
fewer than 100 flows, more sessions of that cell are recorded before any result is looked at.

## Scores and calibrations
Score = raw random forest attack probability of the live model (live_model.joblib). The isotonic score is not used
for the conformal part because its ties gave thresholds of 0.0 (results_part15).
Class-conditional split conformal: q_ben from p over benign calibration flows, q_att from 1-p over attack ones.
- C0: clean calibration only, used for every test session.
- C1: clean and moderate pooled.
- C2: thresholds of the ESTIMATED condition of each window.
- C2*: thresholds of the TRUE condition.
Primary alpha 0.05, secondary 0.01.

## Decision, false blocks, leak
A flow is evidence only if its prediction set is exactly {attack}. Evidence flows go to the unchanged trust engine
(zt_engine.py), at most 50 per window; a window without evidence gives one recovery step. Replay only, nothing is
blocked during recording.
False block = a benign test session that is ever blocked (rate limit or block reported separately).
Leak = share of an attack session's flows in windows up to and including the one where the host is first blocked
(1.0 if never blocked).
Reference row: the current live rule (isotonic p >= 0.5), no conformal sets.

## Condition estimator
Per 2 s window and host: median handshake time (server SYN-ACK to the host's ACK or RST), jitter (mean absolute
difference of successive handshake times) and share of retransmitted packets. Logistic regression fitted on
CALIBRATION windows only. A window without a handshake keeps the session's last estimate, or uses C1 if none.
Accuracy on test windows is reported (all three features, and handshake time alone).

## Intervals
95% bootstrap over sessions (2000 resamples, seed 0) for coverage, set size and leak; Wilson for false blocks.

## Secondary
The same tables with the model from before the first N1 retraining (live_model_before_n1fix.joblib), if it is
still on the VM.

## Limits known in advance
Impairment only on the sender's outgoing side. The two conditions are far apart, so estimating them is likely
easy. Flows in a session are not independent. One VM. Replay, not live blocking. An attacker could imitate a bad
network to get the moderate thresholds.
