"""Trust engine: per-source trust Te -> RATELIMIT / BLOCK / UNBLOCK / UNLIMIT.
Writes command lines to /tmp/zt_cmds.txt (read by zt_controller.py)."""
from collections import deque

CMD_FILE = "/tmp/zt_cmds.txt"
LAM_DOWN, LAM_UP = 0.85, 0.98   # trust drops fast, recovers slowly
K, W = 3, 20                    # gate: K confident-bad flows in last W
CONF = 0.9                      # "confident bad" = p_attack >= 0.9
BLOCK_BELOW, UNBLOCK_AT, LIMIT_BELOW = 0.4, 0.6, 0.7
LIMIT_KBPS = 1000


class TrustEngine:
    def __init__(self, cmd_file=CMD_FILE, send=True):
        self.cmd_file, self.send = cmd_file, send
        self.te, self.hist, self.state = {}, {}, {}   # state: ok / limited / blocked

    def _cmd(self, line):
        if self.send:
            with open(self.cmd_file, "a") as f:
                f.write(line + "\n")
        return line

    def update(self, ip, p_attack):
        t = 1.0 - p_attack
        te = self.te.get(ip, 1.0)
        lam = LAM_DOWN if t < te else LAM_UP
        te = lam * te + (1 - lam) * t
        self.te[ip] = te
        h = self.hist.setdefault(ip, deque(maxlen=W))
        h.append(p_attack >= CONF)
        gate = sum(h) >= K
        st = self.state.get(ip, "ok")
        out = None
        if st != "blocked" and te < BLOCK_BELOW and gate:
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