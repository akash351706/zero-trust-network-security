# Task 5 - fail-safe rules for the AWS block (written 26 Dec 2026, before any AWS run)

1. The SDN block never waits for AWS. The controller and the AWS bridge read the command file separately.
2. An AWS call has a time limit (3 s to connect, 15 s to answer) and is tried at most 3 times. Every try is logged.
3. If AWS fails, the SDN block stays and the failure stays in aws_bridge_log.csv. No AWS block is claimed.
4. Only one lab address (/32) inside ALLOWED_CIDR can be blocked. Addresses in PROTECTED are refused.
5. Every AWS block has an end time (300 s), stored before the rule is created. Cleanup runs every minute.
6. The function uses inbound rules 1-10 only. It never changes other rules. An 11th block is refused and recorded.
7. A rule in 1-10 with no end-time record is removed by cleanup.
8. A failed audit write does not remove the block; the record goes to the Lambda log.
9. Only low-rate traffic between our own two instances. No flood on AWS.

Known limits: no queue for decisions that failed all 3 tries; a block refreshed in the same second as its
expiry can be removed early; a NACL applies to a whole subnet, so the victim has its own subnet.
