# CSE-CIC-IDS2018 check: notes written after seeing results

These are not part of the plan (cicids2018_plan.md). They were added after test A1 failed.

## Load check for A1
A1 flagged no attack flow at all, so the loading step was checked. The same model and
calibrator, run on the testbed's own recorded flows (live_flows.csv, 29,816 rows,
training rows included), flagged 99.96% of attack flows and 0.02% of benign flows at 0.5.
All 79 feature names matched in the 2018 files.

## Why it may have failed (a description, not a tested cause)
Medians of the model's most used features differ between the two sources. Every fifth row
of each 2018 file was used for this table.

| Feature | testbed benign | testbed attack | 2018 benign | 2018 attack |
|---|---|---|---|---|
| Flow Duration (microseconds) | 1,901.9 | 0 | 2,373 | 7,536 |
| Flow IAT Max | 1,483.0 | 0 | 2,112 | 7,245 |
| Fwd Packets/s | 3,663 | 1,000,000 | 676 | 304 |
| Bwd Header Length | 200 | 0 | 40 | 0 |

The typical testbed attack flow has zero duration; the typical 2018 attack flow does not.

## Reading of H1
H1 passed, but the difference is very small: 68 against 98 benign flows flagged out of
269,577. The B3 score cannot go above about 0.82 (D = 0), so its 0.9 row is empty by
construction, not because of the data.

## First try of A2
The first A2 run stopped with "No objects to concatenate" because the script was given
/tmp/cic17 and not /tmp/cic17/data. It was run again with the right folder. Nothing else changed.
