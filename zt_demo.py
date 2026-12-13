"""Live demo: feed fake trust scores for 10.0.0.1 into the engine.
Phase 1: normal (5 steps), Phase 2: attack (12 steps), Phase 3: normal (80 steps)."""
import time
from zt_engine import TrustEngine

e = TrustEngine()
ip = "10.0.0.1"
seq = [0.01] * 5 + [0.99] * 12 + [0.01] * 80
for i, p in enumerate(seq):
    te, st, out = e.update(ip, p)
    print(f"step {i:2d}  p_attack={p:.2f}  Te={te:.2f}  state={st}  {out or ''}", flush=True)
    time.sleep(0.5)