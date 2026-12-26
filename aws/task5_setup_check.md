# Task 5 - setup check, 26 Dec 2026 (NOT a T5 test run, not counted in results)

- Stack zt-lab (aws/zt_stack.yaml, commit 840ec7f) in ap-south-1: CREATE_COMPLETE at 21:59:40 IST (console screenshot).
- probe.py on the attacker to 10.20.2.50: OK lines from about 22:02 (screenshot).
- Manual "block" of 10.20.1.50 from the Lambda Test tab: probe showed BLOCKED/FAILED (reported by the operator, no screenshot).
- Manual "unblock": probe showed OK again (reported by the operator, no screenshot).

No delay was measured. The block was typed by hand and did not come from the detector. The SDN side was not
involved. probe_log.csv with the timestamps stays on the attacker server.
