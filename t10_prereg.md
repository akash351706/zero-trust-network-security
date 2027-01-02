# Item 10 rules: noisy normal hosts, and release after a block (written 2 Jan 2027, before any recording)

## Questions
A. Some normal programs look a little like attacks. Does the trust engine block fewer of them than simpler rules?
B. After a block, is releasing by trust better behaved than releasing after a fixed timer?

## Data: new passive recordings (t10_collect.py). No engine runs while recording and nothing is blocked.
Part A, 100 sessions of 20 windows of 2 s, in a fixed shuffled order, on two networks
(good; moderate = delay 200ms 40ms loss 10%), 5 repeats of each:
- normal host h3: ordinary web requests plus ONE odd but legitimate habit, light (about one event per 5 s) or
  heavy (about one per 1 s):
  beacon (one small UDP message to a listening service), retry (connecting to a service that is switched off),
  health (open a TCP connection to port 80 and close it without sending), reset (open and drop with a reset).
- light attacks from h1, to show the cost of being patient: burst (a 1 s SYN burst every 8 s),
  slowscan (one TCP port probed per second).
Part B, 6 sessions of about 5 minutes from h1 (syn, udp, slowloris, 2 repeats): 10 s quiet, 150 s attack,
then ordinary web requests until the end. SYN and UDP use 1000 packets per second, not --flood, to spare the disk.

## Rules compared (all replay the same saved scores, fed as live_scorer feeds them)
- full: zt_engine.TrustEngine, unchanged.
- B2: block on the first flow with calibrated p >= 0.5.
- B4: block when 3 of the last 20 fed scores have p >= 0.9 (gate only, no trust value).
- Part B only: full's blocking with release after a fixed 60 s or 120 s, then a fresh state.

## Measures and tests
Part A: share of normal sessions with a block (also: with any rate limit or block). Exact sign test on paired
sessions, full against B2 and full against B4, Holm correction over these two, alpha 0.05.
Known in advance: full blocks only when the B4 condition holds, so it cannot block a session that B4 does not.
The open point is how many fewer it blocks, and what that costs on the light attacks (reported, no test).
- PASS against a rule: full blocks fewer normal sessions and Holm p < 0.05.
- NOT TESTABLE: neither full nor that rule blocks any normal session.
- Otherwise NOT SHOWN.
No prediction is made about which habits will score high.

Part B, per session:
- R1: after the first block, full keeps the attacker blocked for at least 95% of the remaining attack time.
- R2: full releases the host within 101 s after the attack stops (the limit used in Task 5 / part 33).
Each passes only if it holds in all 6 sessions; a session never blocked fails both.
The timer rules are reported beside these with no test: attack time let through, and time blocked after the stop.

Known in advance: while strong scores keep arriving, full cannot release. After a stop with no strong score it needs
46 quiet windows (about 92 s) to release, by its constants. The open point is whether recorded traffic behaves so,
most of all slowloris, which can have quiet windows while the attack is still running.

## Rules
No threshold or setting is changed after seeing the data. Nothing is trained on these sessions. A stopped run is
resumed; a session is recorded once. A short check of 3 sessions runs first and is not used in any result.
Failed and unexplained sessions stay in the raw files.

## Limits known before the run
One VM, emulated traffic, one tester; odd habits are simple scripts chosen because they resemble attacks, so the
share blocked is not a rate for real networks; replay, not live blocking (a really blocked TCP client would behave
differently); flows within a session are not independent; at most 200 flows per window are saved.

## Added later on 2 Jan 2027, before any recording: a changed rule ("mixed")
Reason: the engine is fed only flows with p >= 0.5 (plus one 0.0 for a window with none), so a host's ordinary flows
are thrown away whenever one odd flow is in the same window. "mixed" is the same engine with the same constants, fed
every flow (at most 50, evenly in time); a flow below 0.5 counts as 0.0. No new constant.
Chosen using OLD recordings only (t10_dev_mixed.py, results_part40a_mixed_dev.txt): it blocked the same 128 of 128
attack sessions and 0 of 128 normal ones, 3 attacks one window later. That is development, not evidence.
The traffic of Part A was committed (73b3871) before this rule was thought of.

Added traffic (20 sessions, 126 in all): "hidden" attacker on h1, ordinary web requests plus a probe of a random
port, light (one per 5 s) or heavy (one per 1 s), both networks, 5 repeats. This is where the rule is expected to pay.
Tests are now four, with Holm correction over all four: full against B2 and B4, mixed against B2 and full.
"IMPROVEMENT SHOWN" needs: mixed blocks fewer normal sessions than full (Holm p < 0.05) AND keeps the attacker
blocked for at least 95% of the remaining attack time in all 6 long sessions. Hidden attacks are reported beside it.
Known costs of "mixed": an attacker who sends several ordinary flows for each attack flow is not blocked; release
after a block gets faster when the host sends much ordinary-looking traffic, so it no longer depends on time alone.
