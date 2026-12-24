"""Offline check of the three variants on made-up score streams (no VM needed): python3 ablation_selftest.py"""
from zt_engine import TrustEngine
from ablation_engines import NoGateEngine, ThresholdEngine

def first_block(engine, stream):
    for i, p in enumerate(stream, 1):
        te, st, out = engine.update("10.0.0.1", p)
        if st == "blocked":
            return i
    return None

def final_state(engine, stream):
    for p in stream:
        te, st, out = engine.update("10.0.0.1", p)
    return st

mk = {"full": lambda: TrustEngine(send=False), "nogate": lambda: NoGateEngine(send=False), "threshold": lambda: ThresholdEngine(send=False)}
res = {}
for name, f in mk.items():
    res[name] = {"certain attack (p=0.99)": first_block(f(), [0.99] * 50),
                 "uncertain stream (p=0.8)": final_state(f(), [0.8] * 200),
                 "benign (p=0.01)": final_state(f(), [0.01] * 1000)}
for name, r in res.items(): print(name, r)
assert res["full"]["certain attack (p=0.99)"] == 6 and res["nogate"]["certain attack (p=0.99)"] == 6
assert res["threshold"]["certain attack (p=0.99)"] == 1
assert res["full"]["uncertain stream (p=0.8)"] == "limited"      # the gate keeps it from blocking
assert res["nogate"]["uncertain stream (p=0.8)"] == "blocked"    # without the gate it blocks
assert res["threshold"]["uncertain stream (p=0.8)"] == "ok"
assert all(r["benign (p=0.01)"] == "ok" for r in res.values())
print("ablation self-test: all checks passed")
