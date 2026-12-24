import csv, sys, statistics as st

def num(x):
    try:
        v = float(x)
    except Exception:
        return None
    return None if v != v else v

variants = sys.argv[1:] or ["full", "nogate", "threshold"]
print(f"{'variant':10} {'attack':10} {'runs':>4} {'det':>4} {'RL':>3} {'BLK':>3} {'med_s':>6} {'max_s':>6} {'dec_med':>7}")
for v in variants:
    try:
        with open(f"ablation_{v}_runs.csv", newline="") as f:
            rows = list(csv.DictReader(f))
    except FileNotFoundError:
        print(v, "file not found")
        continue
    for a in sorted({r["attack"] for r in rows}):
        rs = [r for r in rows if r["attack"] == a]
        d = [r for r in rs if num(r["delay_s"]) is not None]
        dl = [num(r["delay_s"]) for r in d]
        dc = [num(r["decision_s"]) for r in d if num(r["decision_s"]) is not None]
        rl = sum(1 for r in d if r["action"] == "RATELIMIT")
        bk = sum(1 for r in d if r["action"] == "BLOCK")
        med = f"{st.median(dl):.2f}" if dl else "-"
        mx = f"{max(dl):.2f}" if dl else "-"
        dm = f"{st.median(dc):.2f}" if dc else "-"
        print(f"{v:10} {a:10} {len(rs):4d} {len(d):4d} {rl:3d} {bk:3d} {med:>6} {mx:>6} {dm:>7}")
