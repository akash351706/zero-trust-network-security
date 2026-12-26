# Task 5 - expected results and pass targets (written 26 Dec 2026, BEFORE any AWS run)

The detector runs on the SDN testbed only. Its decision for h3 (10.0.0.3) is applied to the mapped address
of the attacker instance. AWS traffic is not scored by the detector.

| Test | Runs | Pass target |
|---|---|---|
| T5a same decision blocks both planes | 10 | every BLOCK: AWS probe fails and SDN ping fails; every release restores both |
| T5b AWS action fails (FAULT=fail) | 3 | SDN block applies; 3 logged tries; no NACL deny rule |
| T5c AWS action delayed (FAULT=delay, DELAY_S=8) | 3 | SDN block not delayed by it; AWS block appears late; one rule only |
| T5d expiry without unblock | 3 | rule gone within 300 s + 90 s |
| T5e forbidden address requested | 3 | refused; no rule added |

Delay from decision to first failed probe is reported for every T5a run. The E5 target (95% within 2 s) is
unchanged and is measured in Task 8. Failed and unexplained runs are kept.
