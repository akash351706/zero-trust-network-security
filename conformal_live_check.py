"""Should the saved conformal sets be connected to the live scorer? (plan, Task 2: live path check)
Offline and made after the fact: it applies the thresholds saved in live_model.joblib to the flows already recorded
for Task 9 (t9_flows.csv.gz, column p_cal). Nothing is fitted or changed.  python conformal_live_check.py"""
import joblib, pandas as pd

q = joblib.load("live_model.joblib")["q"]
d = pd.read_csv("t9_flows.csv.gz", usecols=["SrcIP", "p_cal", "session"])
s = pd.read_csv("t9_sessions.csv")
d = d[d.SrcIP != "10.0.0.2"].copy()                       # only what the hosts send
d["cls"] = d.session.map(s.set_index("session")["class"])
out = ["PART 32 - CONFORMAL SETS IN THE LIVE PATH (31 Dec 2026)", "",
       f"Saved thresholds (alpha: benign, attack): " + ", ".join(f"{a}: {v['ben']:g}, {v['att']:g}" for a, v in q.items())]
for a, v in q.items():
    in_ben, in_att = d.p_cal <= v["ben"], (1 - d.p_cal) <= v["att"]
    d["amb"] = ~((in_ben & ~in_att) | (in_att & ~in_ben))  # trust_spec 2: not confident-benign, not confident-attack
    out += ["", f"alpha {a}: the thresholds applied to the Task 9 flows (moderate and severe network)"]
    for cls in ("benign", "attack"):
        g = d[d.cls == cls]
        per = g.groupby("session").agg(amb=("amb", "any"), high=("p_cal", lambda p: bool((p >= 0.5).any())))
        out.append(f"  {cls}: {len(g)} flows, ambiguous {100 * g.amb.mean():.1f}% | sessions with an ambiguous flow "
                   f"{int(per.amb.sum())} of {len(per)} | sessions with a flow p >= 0.5: {int(per.high.sum())} of {len(per)}")
print("\n".join(out))
