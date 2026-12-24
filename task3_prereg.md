# Task 3 - does the entity trust engine help on difficult NORMAL traffic? (E3)  - written 24 Dec 2026, BEFORE any run
## Question
On normal traffic that looks suspicious to a per-flow detector, does the entity-trust engine (full) cause fewer false actions
than a per-flow rule (B2: block if p_attack >= 0.5, no state) and the uncalibrated Phase 1 formula (B3: block if T < 0.5)?
## Traffic types (all from host h3 to the web server h2, labelled Benign)
1. flash crowd: many parallel short HTTP requests (curl/ab burst) for 20 s
2. admin scan: a benign port/service check of the server (nmap -sT of a few ports, low rate)
3. backup: one long large transfer (wget of a large file from h2, 60 s)
4. noisy user on a poor network: curl loop under netem delay 300 ms, jitter 60 ms, loss 20 %
Each type: at least 10 runs. Each run is scored by all four variants: full, no-gate, B2, B3 (same flows, offline replay of the recorded flows plus live confirmation for a subset).
## Step 0 (gate before the comparison)
Confirm that some normal flows of each type score HIGH (p_attack >= 0.5). If no normal flow scores high, there is nothing for the engine to help with; then the result is "not testable on this traffic" and it is reported that way, not hidden.
## Hypotheses (directional, stated before data)
H1: full has a lower false-block rate than B2 on traffic types where some flows score high.
H2: full is not worse than B2/B3 in time-to-block on the attack runs already measured (E8): median not more than 2x B2.
## Primary metric
false-block rate = share of benign RUNS (not flows) in which the variant issues BLOCK. Secondary: share of runs with any RATELIMIT; flows over 0.5.
## Pass target (set now)
PASS if full has 0 false blocks in all 4 types x 10 runs AND B2 or B3 has at least 1 false block in some type (the engine shows a measurable benefit);
NO-BENEFIT if full and the baselines both have 0 false blocks (reported as "baselines were already clean; engine benefit not shown");
FAIL if full has more false blocks than B2.
Statistics: exact paired comparison on run outcomes (McNemar / sign test), Holm correction across the 4 types; 95% Wilson interval on each rate.
## Rules
No threshold or parameter is changed after seeing these runs. Failed, invalid and unexplained runs stay in the committed raw files. Wording: "measured on this testbed".
## Known limits (stated now)
Single VM, three hosts; traffic made by simple tools; flows from one run are not independent; the model was trained on the same hosts/tools; calibrated model thresholds are degenerate on easy data (Task 2c).
