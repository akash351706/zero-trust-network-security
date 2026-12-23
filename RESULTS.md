\# Results



All numbers below come from files in this repository. Anything not measured yet says "not yet measured".

Testbed: one Ubuntu VM, Mininet (1 switch, 3 hosts), os-ken OpenFlow 1.3 controller. Latency is measured on a quiet machine.



\## 1. Live closed loop (Phase 2 testbed)



Proven: BLOCK and UNBLOCK (ping 100% loss, then 0%), RATELIMIT with an OpenFlow meter (54.6 Gbit/s to 1.06 Mbit/s at a 1000 kbit/s limit), automatic recovery (UNBLOCK 125 s after a block, UNLIMIT 29 s later), other hosts unaffected during a block.

Source: results\_part7\_live.txt



Reaction time, attack start to first RATELIMIT or BLOCK (2 s window, median seconds):



| Attack | Runs | Detected | Median | Notes |

|---|---|---|---|---|

| slowloris | 5 to 10 | all | 2.1 to 2.3 s | |

| SYN flood | 5 to 15 | all but one stall | 2.6 to 2.7 s | one run stalled 40 s (capture) |

| UDP flood | 5 to 15 | all valid runs | 3.1 to 3.4 s | |

| port scan | 5 to 10 | all | 14.9 to 15.2 s | this is the scan tool's own duration |



Known open limit: about 2 in 80 runs showed an unexplained capture stall of 40 to 47 s.

Sources: results\_part7\_latency\_final.txt, results\_part7\_fix1\_final.txt



\## 2. False alarms on normal traffic



| Test | Result |

|---|---|

| Slow browsing, 3.5 min | no action, trust stayed 1.00 |

| Large file downloads (30 MB, two hosts) | no action |

| Heavy small requests, 3 loops for 60 s, old model | rate-limited 132 s or more, lowest trust 0.267, never blocked |

| Same test after retraining on heavy normal traffic (Fix 1) | 0 s rate-limited, trust stayed 1.00 (the new run had fewer flows per window: 221 vs 405) |



The block gate (3 confident attack flows in the last 20) prevented every wrong block.

Sources: results\_part7\_multiattack.txt, results\_part7\_false\_alarm\_bigfile.txt, results\_part7\_heavy\_small\_requests.txt, results\_part7\_fix1\_final.txt



\## 3. Detector quality



\- Testbed model, unseen sessions of known attack types: attack recall 0.9999, false alarm rate 0.0004.

\- Testbed model on a never-seen attack type: SYN flood, HTTP flood, DDoS recall about 1.0, but slowloris recall 0.0 (never seen in training). Live training with slowloris recordings fixed this for the live model.

\- A model trained only on CICIDS2017 does not transfer to the testbed: AUROC 0.5875 zero-shot.

\- Calibrated probabilities (conformal, time-based split, target coverage 0.95): measured coverage 0.9479 on the later test period. Per attack type coverage is lower for DoS (0.918) and port scan (0.918), and 0.0 for the "Other" class.

Sources: results\_part4\_testbed\_model.txt, results\_part8\_conformal.txt



\## 4. Stealthy attacker (evasion frontier, offline, CICIDS2017)



Probability that an attacking source is blocked within 1000 flows, by the fraction f of its flows that are attacks:



| f | 0.02 | 0.05 | 0.10 and above |

|---|---|---|---|

| DoS, DDoS, PortScan, BruteForce, WebAttack | 0 | 0.23 to 0.32 | 1.0 |



At f = 0.05 about 46 to 47 attack flows get through before the block; at f of 0.3 and above only 6 to 8. The "Other" class (361 test flows, mean attack probability 0.004) is not detected at all.

Source: results\_part6\_evasion.txt



\## 5. Block budget policy (offline, CICIDS2017)



At a false-block budget of 0.1% (settings chosen on validation, results on the later test period):



| Policy | Attack blocked | Benign wrongly blocked | Innocent sources affected |

|---|---|---|---|

| Per-flow threshold | 97.7% | 0.099% | 17 |

| Entity trust only | 99.5% | 0.000% | 0 |

| Hybrid | 99.5% | 0.060% | 6 |



Not yet built into the live system.

Source: results\_part7\_policy.txt



\## 6. Ablation (target table, partly measured)



| Configuration | Attack recall | Heavy-load false rate-limit | Detect to rate-limit | Recovery |

|---|---|---|---|---|

| 1. Baseline random forest, uncalibrated | not yet measured live | not yet measured | not yet measured | not applicable (manual) |

| 2. Calibrated model without trust engine | not yet measured live | not yet measured | not yet measured | not yet measured |

| 3. Full framework (calibrated, trust engine, gate) | 1.0 held-out (optimistic) | 0 s after Fix 1 (132 s or more before) | 2.6 to 3.4 s for floods | UNBLOCK 125 s after block, UNLIMIT 29 s later |



\## 7. Honest limits



\- One VM, one attacker, one server, 5 to 15 runs per latency test.

\- Live held-out numbers come from the same recording sessions and are optimistic.

\- Heavy normal traffic is fixed in one test only; other heavy patterns are not yet tested.

\- Planned and not finished: condition-aware conformal calibration under network impairment (N1), budget policy in the live system (N2), AWS deployment, resilience tests.


## 8. Resilience (live testbed)

| Failure | What happens | Source |
|---|---|---|
| Scorer crashes while a host is blocked | The block stays (fails closed) | results_part7_resilience_scorer_crash.txt |
| Scorer restarts after that | Before the fix the block was orphaned and only a manual UNBLOCK released it. Fixed: the scorer resets all blocks and limits when it starts (10 s after restart, host reachable again). Trade-off: an ongoing attack is freed until re-detected (about 3 s). | results_part7_fix_orphaned_block.txt |
| Controller crashes | Normal traffic also stops (single point of failure). It recovers by itself within about 15 s when the controller restarts. | results_part7_resilience_controller_crash.txt |

Not yet tested: switch restart, a block that is active during a controller restart, two failures at once.

## 9. Robustness under a bad network (netem on the live testbed, 21-22 Dec 2026)

Why: a model trained only on a clean network wrongly limited a normal user on a lossy network (false-alarm problem),
and attacks from a lossy network may look different. Netem (delay and loss) was applied to one host at a time.

Detection time (seconds, attack start to first RATELIMIT or BLOCK, median; detected runs out of runs):

| Attacker network | syn_flood | udp_flood | slowloris | port_scan |
|---|---|---|---|---|
| clean (retrained model) | 2.7 (3/3) | 3.0 (7/8) | 2.2 (8/8) | 15.1 (3/3) |
| 100 ms, 5 percent loss | 2.9 (13/13) | 3.1 (5/5) | 4.3 (5/5) | 15.6 (5/5) |
| 300 ms, 20 percent loss, before scan fix | 5.6 (5/5) | 3.2 (5/5) | 4.2 (5/5) | 17.3 (3/5) |
| 300 ms, 20 percent loss, after scan fix | 2.8 (5/5) | 2.9 (5/5) | 4.4 (5/5) | 16.6 (5/5) |

Finding 1: the clean-trained model limited a normal user on 100 ms / 5 percent loss (Te 0.45 to 0.61, one strong flow).
Finding 2: retraining with normal flows recorded under netem removed that false alarm (see results_part9_*.txt).
Finding 3: under 300 ms / 20 percent loss, port scans were missed 2 of 5 times; recording scan and normal flows under
that network and retraining fixed it (5 of 5). The scans used for training were recorded under the same network
setting as the test, so this is partlyin-distribution.

Normal-user false alarms with the final model (windows limited or blocked, highest flow score):
clean heavy small requests 0 (0.329); big downloads 0 (0.096); 100 ms / 5 percent 0 (0.111); 300 ms / 20 percent 0
(0.553, lowest Te 0.848, limit threshold 0.7, so the margin is smaller than before).

Open limits: 3 to 13 runs per cell, one VM, netem is a simulation of a bad network, one unexplained 17 s SYN
outlier, one unexplained UDP miss (not repeated), slowloris is about 2 s slower under delay and loss, mixed traffic
and other loss levels not measured. Files: results_part9_*.txt.

## 10. N1 in reduced form: calibration under network conditions (23 Dec 2026)

Held-out normal traffic (flows never used for training) was recorded under three network conditions and scored with the
current model. No flow scored above 0.5 in any condition.

| Condition | Flows | Mean score | Max score | 99% conformal threshold |
|---|---|---|---|---|
| clean | 297 | 0.005 | 0.322 | 0.322 |
| moderate (100 ms, 5% loss) | 261 | 0.008 | 0.174 | 0.148 |
| heavy (300 ms, 20% loss) | 312 | 0.029 | 0.220 | 0.220 |

Only clean versus degraded network could be told apart reliably from one feature (second-half test: clean 147/147, heavy
154/154, moderate 0/129). A condition-dependent threshold was therefore not built; the thresholds differ little while
attacks score about 0.9 to 1.0. Limits: one traffic type, 261 to 312 flows per condition, flow level, testbed capture effects
(packet sizes are multiples of 1448). Files: results_part10_*.txt, n1_calibration.py, n1_condition_signal.py, n1_condition_estimator.py.

## 11. Cost and restarts (23 Dec 2026)

- SYN flood cost: controller about 87% of one core on average (62 to 98%), scorer up to 96%; memory about 61 MB (controller)
  and181 MB (scorer); idle 0 to 1% (results_part11_resources_flood.txt). One run, VM saturated.
- The block is a switch rule (priority 100, nw_src, drop): about 299,000 to 375,000 packets/s dropped, and the controller
  table-miss counter did not grow after the block (results_part11_block_rule_in_switch.txt). The controller stayed busy
  about 35 s after the block and one block took about 12 s; cause not tested.
- A block survived a controller restart (one test); a controller restart is about a 15 s outage for all hosts
  (results_part9_block_survives_controller_restart.txt).
- A scorer restart during a flood re-blocked the attacker in the first window (results_part9_scorer_restart_during_attack.txt).
- Not tested: switch (Open vSwitch) restart, packet-in backlog hypothesis.
