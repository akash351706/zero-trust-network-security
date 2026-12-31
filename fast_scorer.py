"""Faster settings for the live scorer (rules: speed_prereg.md). live_scorer.py itself is not changed.
    sudo ~/score-env/bin/python fast_scorer.py
Changes: (1) packets are handed over every 0.1 s (ztcap.py), so the wait after a window is 0.25 s, not 1.1 s;
(2) 1 s windows, not 2 s; recovery still takes one step per 2 s without evidence, as before;
(3) at most 500 flows per source per window are measured and scored, spread evenly over the window."""
import os, subprocess, sys
from subprocess import DEVNULL
import numpy as np, pandas as pd
import extract_flows as ef
import live_scorer as ls
from zt_engine import TrustEngine

WINDOW, MARGIN, BLOCK_MS, FLOW_CAP = 1.0, 0.25, 100, 500
RECOVERY_S = 2.0                      # one recovery step per this much time without evidence
HERE = os.path.dirname(os.path.abspath(__file__))
_OLD = {k: getattr(ls, k) for k in ("WINDOW", "MARGIN", "_start", "read_flows")}


class FastEngine(TrustEngine):
    """process_window feeds 0.0 exactly once for a window without evidence. With windows shorter than RECOVERY_S
    that step is held back until RECOVERY_S of such windows have passed, so recovery in seconds does not change."""
    window_s = WINDOW

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.quiet = {}

    def update(self, ip, p_attack):
        if p_attack == 0.0:
            q = self.quiet.get(ip, 0.0) + self.window_s
            if q < RECOVERY_S - 1e-9:
                self.quiet[ip] = q
                return self.te.get(ip, 1.0), self.state.get(ip, "ok"), None
            self.quiet[ip] = q - RECOVERY_S
        else:
            self.quiet[ip] = 0.0
        return super().update(ip, p_attack)


def _start(ifc):
    path = os.path.join(ls._DIR, ifc + ".pcap")
    with open(os.path.join(HERE, "ztcap_stats.log"), "a") as log:
        proc = subprocess.Popen([sys.executable, os.path.join(HERE, "ztcap.py"), ifc, path, str(BLOCK_MS)],
                                stdout=DEVNULL, stderr=log)
    ls._CAP[ifc] = {"proc": proc, "path": path, "pos": 0, "head": None, "wait": []}


def capped_flows(path, keep, cap=FLOW_CAP):
    """flows_from_pcap, but the feature calculation is done only for the flows that will be scored."""
    real = ef.finish
    ef.finish = lambda f: f                 # first collect the raw flows
    try:
        raw = ef.flows_from_pcap(path)
    finally:
        ef.finish = real
    raw = [f for f in raw if keep(f)]
    if cap and len(raw) > cap:
        raw.sort(key=lambda f: f["t0"])
        raw = [raw[i] for i in np.linspace(0, len(raw) - 1, cap).astype(int)]
    return [real(f) for f in raw]


def read_flows(files):
    rows = []
    for ifc, path in files:
        rows += capped_flows(path, lambda f: f["src"] == ls.IFACES[ifc] and f["dst"] in ls.SERVERS)
    return pd.DataFrame(rows)


def apply():
    """Switch live_scorer to the fast settings."""
    ls.WINDOW, ls.MARGIN, ls._start, ls.read_flows = WINDOW, MARGIN, _start, read_flows


def restore():
    for k, v in _OLD.items():
        setattr(ls, k, v)


def main():
    apply()
    ls.TrustEngine = FastEngine
    ls.main()


if __name__ == "__main__":
    main()
