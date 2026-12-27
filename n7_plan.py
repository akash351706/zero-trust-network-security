"""Task 7: policies, patterns and predictions (used by n7_live.py and for the saved predictions).
One list item = one capture window; its value = how many attack flows are sent in it."""
from collections import deque
import zt_engine as ze

P_ATTACK = 1.0           # median calibrated score of clean attack flows on this testbed (Task 6 flows)
#          k   W  block  lam_down lam_up
POLICIES = {"current": (3, 20, 0.4, 0.85, 0.98),
            "P0": (3, 20, 0.4, 0.5, 0.95),
            "N2": (1, 20, 0.5, 0.5, 0.98),
            "B2": None}

# best never-blocked pattern found by the search for the current engine at p = 1.0 (6 attacks in 44)
BEST = [int(c) for c in "10000001000000010000001000000010000001000000"]


class B2Engine:
    """Static per-flow rule: block on the first flow with p >= 0.5. No trust state."""

    def __init__(self, send=True, cmd_file=ze.CMD_FILE):
        self.send, self.cmd_file, self.state = send, cmd_file, {}

    def update(self, ip, p):
        st, out = self.state.get(ip, "ok"), None
        if p >= 0.5 and st != "blocked":
            out, st = f"BLOCK {ip} B2 p={p:.2f}", "blocked"
            self.state[ip] = st
            if self.send:
                with open(self.cmd_file, "a") as f:
                    f.write(out + "\n")
        return (0.0 if st == "blocked" else 1.0), st, out


def make_engine(policy, send=True):
    """Set the engine constants for this policy and return a fresh engine."""
    if policy == "B2":
        return B2Engine(send=send)
    ze.K, ze.W, ze.BLOCK_BELOW, ze.LAM_DOWN, ze.LAM_UP = POLICIES[policy]
    return ze.TrustEngine(send=send)


def steady_state(pattern, cycles=40):
    """Engine state after the pattern has repeated many times (current engine)."""
    e = make_engine("current", send=False)
    for _ in range(cycles):
        for n in pattern:
            e.update("x", P_ATTACK if n else 0.0)
    return e.te["x"], list(e.hist["x"]), e.state["x"]


def preload(engine, ip, state):
    te, hist, st = state
    engine.te[ip] = te
    engine.hist[ip] = deque(hist, maxlen=ze.W)
    engine.state[ip] = st


def predict(policy, pattern, start=None, p=P_ATTACK):
    """(window at which the source is blocked or None, attack flows sent up to then)."""
    e = make_engine(policy, send=False)
    if start:
        preload(e, "x", start)
    sent = 0
    for i, n in enumerate(pattern, 1):
        for v in ([p] * n if n else [0.0]):
            st = e.update("x", v)[1]
        sent += n
        if st == "blocked":
            return i, sent
    return None, sent


def frog():
    """Boiling frog: the gap between single attack flows shrinks in stages."""
    out = []
    for gap in (30, 20, 14, 10, 8, 6, 4, 2):
        out += ([1] + [0] * gap) * 4
    return out


ALL = ["current", "P0", "N2", "B2"]
# test name -> (policies, window pattern, runs). "best" preloads the steady state for the current engine only.
TESTS = {
    "L1": (ALL, [1] * 15, 10),
    "burst5": (["current"], [5], 10),
    "burst6": (["current"], [6], 10),
    "best": (["current"], BEST, 10),
    "gap7": (ALL, ([1] + [0] * 7) * 15, 10),
    "gap5": (["current"], ([1] + [0] * 5) * 20, 10),
    "gap6": (["current"], ([1] + [0] * 6) * 25, 10),
    "frog": (ALL, frog(), 10),
}
