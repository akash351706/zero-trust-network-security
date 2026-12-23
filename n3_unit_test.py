"""N3 unit test: checks the evasion-simulation rule against hand-derived values.
The rule is copied from part6_evasion.py (same constants). Needs no data files."""
from collections import deque

LAM_DOWN, LAM_UP, TAU_L, TAU_H, W, K, P_CONF = 0.85, 0.98, 0.40, 0.60, 20, 3, 0.90

def first_block(p_stream):
    te, win = 1.0, deque(maxlen=W)
    for i, p in enumerate(p_stream):
        T = 1.0 - p
        lam = LAM_DOWN if T < te else LAM_UP
        te = lam * te + (1 - lam) * T
        win.append(p >= P_CONF)
        if te < TAU_L and sum(win) >= K:
            return i + 1          # number of flows seen when blocked
    return None

# 1. All flows are certain attacks (p=1): trust = 0.85^n. 0.85^5=0.4437 (>0.4), 0.85^6=0.3771 (<0.4) -> block at flow 6.
assert first_block([1.0] * 50) == 6, first_block([1.0] * 50)
# 2. Confident attacks (p=0.99): trust = 0.01+0.99*0.85^n; n=5 -> 0.449, n=6 -> 0.383 -> block at flow 6.
assert first_block([0.99] * 50) == 6, first_block([0.99] * 50)
# 3. Gate: p=0.8 is bad but not confident (<0.9). Trust goes below 0.4 but the evidence gate never opens -> never blocked.
assert first_block([0.8] * 200) is None
# 4. Benign flows (p=0.01) never blocked.
assert first_block([0.01] * 1000) is None
# 5. Only 2 confident attacks in the window (K=3) -> not blocked, even with low trust from other bad flows.
assert first_block([0.99, 0.99] + [0.85] * 100) is None
print("N3 unit test: all 5 checks passed")
