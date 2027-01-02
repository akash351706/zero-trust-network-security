# Comparison with Suricata: rules (written 2 Jan 2027, before any run with Suricata on the testbed)

## Question
How does the proposed loop compare with an established intrusion detection system on the same traffic?

## Systems
- Ours: low-latency configuration (fast_scorer.py), same model, thresholds and trust constants as before.
  The engine runs with send=False, so nothing is blocked during these runs and both systems see the same packets.
- Suricata-ET: Ubuntu package with the Emerging Threats Open rules from suricata-update, default settings.
- Suricata-ET+rate: the same plus three rate rules (SYN per 1 s, SYN per 10 s, UDP per 1 s, per source).
  Their limits are set by the script from 5 calibration sessions of NORMAL traffic only (twice the highest count,
  at least 100), before any test run. Attack runs are never used to set them.
- One Suricata process (-k none, ports of h1 and h3) serves both rule sets; alerts are split by rule number.

## Runs
- 4 attacks x 10 runs = 40 attack runs of 20 s, random order. 5 normal types x 10 = 50 normal sessions of 40 s.

## Measures
- Attack detected: ours = block decision; also first flow with p >= 0.5. Suricata = first alert with severity 1 or 2
  on the attacker's address.
- Time from attack start: ours = time the window result is ready (the controller adds up to 0.2 s to act);
  Suricata = time the alert line appears in fast.log (the packet time is also kept).
- Normal session acted on: ours = rate limit or block; Suricata = any alert of severity 1 or 2 on the host's address
  (alerts of any severity are reported too).
- CPU time and memory of both systems and of the controller in every run.

## Hypothesis and pass rules
- H1: ours acts on no more normal sessions than Suricata-ET+rate alerts on.
- H2: ours reaches a block decision in at least as many attack runs as Suricata-ET raises an alert.
- No pass rule on speed. EXPECTED: Suricata-ET+rate alerts sooner than ours blocks on floods and port scans.

## Limits known before the runs
Suricata here only detects; its inline blocking mode is not tested. The rate rules are simple and written by us.
Normal traffic and attack tools are the same kinds used to train our model, which favours ours.
Every run is kept and reported.
