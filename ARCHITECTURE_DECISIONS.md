# Architecture decisions (Phase 2, trust-score zero trust on a Mininet testbed)

Every number below comes from a results file in this repository (file names in brackets). Things that were not built or
not tested are marked "not built" or "not tested".

## 1. Trust is a smoothed score, not a single decision
Each source host gets a trust value Te that is updated every 2 s window: Te_new = lam * Te + (1 - lam) * T, where T is
1 minus the model's attack probability for the window. lam is 0.85 when T < Te (trust falls fast) and 0.98 when T >= Te
(trust recovers slowly). Why: one noisy window should not decide anything, an attack should be punished quickly, and a host
that stops attacking should come back, but not at once. Measured: recovery from Te near 0 to 0.6 takes about 45 windows
(about 90 s to 2 min) [RESULTS.md, resilience section].

## 2. Block needs evidence, not just a low score
A host is blocked only if Te < 0.4 AND at least 3 confident-bad flows (probability >= 0.9) were seen in the last 20 windows.
Rate limiting (1000 kbps) starts at Te < 0.7. Release path: blocked, then unblock plus rate limit at Te >= 0.6, then free at
Te >= 0.7. Why the evidence gate: one low score should not block a host. Not measured: the benefit of the gate on its own (ablation rows 1 and 2 are not yet measured live [RESULTS.md section 6]). Measured: before Fix 1 a normal host under heavy load was rate-limited for 132 s or more, after Fix 1 for 0 s [RESULTS.md section 6].

## 3. The block lives in the switch, not in the controller
The block is an OpenFlow rule (priority 100, match ip and nw_src, action drop). Measured during a SYN flood: the rule dropped
about 299,000 to 375,000 packets/s and the controller table-miss counter did not grow after the block [results_part11_block_rule_in_switch.txt].

## 4. The controller is a bottleneck during a flood
During a SYN flood the controller used about 87 % of one core on average (62 to 98 %), the scorer up to 96 %; memory at the end
was about 61 MB (controller) and 181 MB (scorer) [results_part11_resources_flood.txt]. The controller stayed busy for about 35 s
after the block and one block took about 12 s instead of the usual 3 s; the cause is not tested (hypothesis: backlog of
packet-in messages). Not built: packet-in rate limiting or a meter in front of the controller.

## 5. The scorer is a separate process that talks to the controller through a command file
The scorer captures traffic with tcpdump on the switch ports, builds flows per 2 s window, scores them with the model and appends
BLOCK / UNBLOCK / RATELIMIT / UNLIMIT lines to a file the controller reads; every action is written to an audit log (JSON lines).
Why: the model can be changed or restarted without touching the controller. Cost: file polling latency and a saturated controller
reads commands late (see 4).

## 6. Restarts
A block survived a controller restart in one test (the block is held in the switch); a controller restart is a short outage
(about 15 s) for all hosts [results_part9_block_survives_controller_restart.txt]. A scorer restart during a flood re-blocked the
attacker in the first window [results_part9_scorer_restart_during_attack.txt]. Not tested: switch (Open vSwitch) restart.

## 7. The model must be trained with the network it will see
A model trained on a clean network limited normal users on a lossy network (Te 0.45 to to 0.61). Retraining with normal flows recorded
under netem fixed this, and scans needed their own netem recordings [RESULTS.md section 9]. Held-out normal traffic under three
network conditions gave no flow above 0.5 [results_part10_n1_calibration_heldout.txt].

## 8. A condition-dependent threshold was tried and not adopted
Only clean versus degraded network could be told apart reliably from one feature (moderate versus heavy could not), and the
thresholds differ little (0.15 to 0.32) while attacks score about 0.9 to 1.0, so one global threshold stays
[results_part10_n1_condition_estimator.txt].

## 9. Not built (Phase 3 ideas, not claims)
Mapping the block to eBPF/XDP on a real host, packet-in protection for the controller, a real network instead of netem, cloud
deployment. These are ideas only.

## Limits that apply to everything above
One virtual machine, a simulated network (Mininet and netem), small samples (3 to 15 runs per cell), one traffic type for normal
users, results from 20 to 23 Dec 2026.

