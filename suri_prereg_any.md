# Added Suricata variant: EXTERNAL_NET any (written 2 Jan 2027, AFTER the first comparison, BEFORE this run)

Why: in the first run Suricata-ET alerted in 0/40 attack runs. With the default settings the attacker (10.0.0.1)
is inside HOME_NET, so rules for outside attackers could not fire. That is unfair to Suricata for an inside attacker.

Change: `--set vars.address-groups.EXTERNAL_NET=any`. Nothing else: same rules, same rate-rule limits (reused from
suri_thresholds.json), same runs, seeds, measures and pass rules (H1, H2 of suri_prereg.md). Nothing in our system
is changed. Command: `suri_run.py any`, then `suri_analyze.py any`.

Both runs are reported. Our system is measured again in this run; those numbers are reported as a repeat.
No expectation is stated on how many ET rules will fire.
