"""Decision-logic variants for the live ablation (E8). zt_engine.TrustEngine (the full framework) is not changed.
  nogate    : same trust smoothing, rate limit and block, but the evidence gate is OFF (block as soon as Te < 0.4).
  threshold : simple baseline, no trust memory: BLOCK when one flow has p_attack >= 0.9, UNBLOCK after hold_s seconds
              once the source sends nothing confident again. Chosen once here, not tuned on any result."""
import time
from collections import deque
from zt_engine import (TrustEngine, LAM_DOWN, LAM_UP, W, CONF, BLOCK_BELOW, UNBLOCK_AT, LIMIT_BELOW, LIMIT_KBPS)


class NoGateEngine(TrustEngine):
    def update(self, ip, p_attack):
        t = 1.0 - p_attack
        te = self.te.get(ip, 1.0)
        lam = LAM_DOWN if t < te else LAM_UP
        te = lam * te + (1 - lam) * t
        self.te[ip] = te
        self.hist.setdefault(ip, deque(maxlen=W)).append(p_attack >= CONF)
        st = self.state.get(ip, "ok")
        out = None
        if st != "blocked" and te < BLOCK_BELOW:                      # no gate
            if st == "limited":
                out = self._cmd(f"UNLIMIT {ip} engine")
            out = self._cmd(f"BLOCK {ip} Te={te:.2f}")
            self.state[ip] = "blocked"
        elif st == "ok" and te < LIMIT_BELOW:
            out = self._cmd(f"RATELIMIT {ip} {LIMIT_KBPS} Te={te:.2f}")
            self.state[ip] = "limited"
        elif st == "blocked" and te >= UNBLOCK_AT:
            self._cmd(f"UNBLOCK {ip} Te={te:.2f}")
            out = self._cmd(f"RATELIMIT {ip} {LIMIT_KBPS} Te={te:.2f}")
            self.state[ip] = "limited"
        elif st == "limited" and te >= LIMIT_BELOW:
            out = self._cmd(f"UNLIMIT {ip} Te={te:.2f}")
            self.state[ip] = "ok"
        return te, self.state.get(ip, "ok"), out


class ThresholdEngine(TrustEngine):
    def __init__(self, hold_s=30.0, conf=0.9, **kw):
        super().__init__(**kw)
        self.hold_s, self.conf, self.block_t = hold_s, conf, {}

    def update(self, ip, p_attack):
        now = time.monotonic()
        st = self.state.get(ip, "ok")
        out = None
        if st != "blocked" and p_attack >= self.conf:
            out = self._cmd(f"BLOCK {ip} threshold p={p_attack:.2f}")
            self.state[ip] = "blocked"; self.block_t[ip] = now
        elif st == "blocked" and p_attack < self.conf and now - self.block_t[ip] >= self.hold_s:
            out = self._cmd(f"UNBLOCK {ip} threshold hold over")
            self.state[ip] = "ok"
        self.te[ip] = 1.0 - p_attack
        return self.te[ip], self.state.get(ip, "ok"), out
