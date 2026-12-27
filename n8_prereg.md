# Task 7b: why attack flows score low or are missed (written 27 Dec 2026, before this diagnostic was run)

## Why
Task 7 (results_part21_n3_n2.txt): 268 of 1411 single-flow windows scored p < 0.5, and in the fast test only
1222 of 2400 sent flows reached the scorer. Both causes are untested.

## Part A: are packets lost by the 2 s capture?
- Capture command exactly as in live_scorer.py on s1-eth1 (mode "current"), and the same with --immediate-mode
  (mode "immediate"). 30 trials per mode, alternated. 50 SYN packets at 20 per second in each trial.
- A second capture that runs for the whole trial records every SYN sent. A packet is matched by its TCP source port.
- Result: share of SYNs found in the 2 s capture, by the time since the capture was started.
- HYPOTHESIS A: in "current" mode packets late in the window are lost, and "immediate" mode keeps them.
- Supported if, for offsets 1.25 to 1.75 s, "current" keeps less than 90% and "immediate" keeps at least 95%.

## Part B: are low scores linked to the two packet counters that the test harness runs?
- 200 single SYN flows, one per 2 s window, sent and captured as in Task 7. Blocks of 10 alternate between
  counters on and counters off. Every feature and the score are saved.
- HYPOTHESIS B: the share with p < 0.5 is at least 10 percentage points higher with the counters on.
- Exploratory: packet count and feature values of flows with p < 0.5 against flows with p >= 0.9.

## Rules
- Diagnostic only: no trust decision, no blocking, and no Task 7 result is replaced.
- If a hypothesis is not supported, the cause stays listed as unknown.
- live_scorer.py is not changed by this test. Any later fix gets new predictions before new runs, and the results
  before and after the fix are both reported.
