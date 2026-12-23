"""Latency model of the live scorer loop (offline, from latency_runs_v2.csv + latency_windows_v3.csv).
The loop is sequential: capture (window_s) -> read flows -> score -> next capture. No queue builds up,
so time to a decision = sum of the cycle times of the windows up to the first limited/blocked state.
Cycle time = window_s + read_s + score_s, and read_s / score_s grow with the number of flows in the window.
A run is identified by (attack, window_s, t0): run numbers repeat across harness sessions.
Check: fit read/score on half of the runs, predict decision time of the other half from their flow counts."""
import numpy as np, pandas as pd
pd.set_option("display.width", 220)
r = pd.read_csv("latency_runs_v2.csv"); w = pd.read_csv("latency_windows_v3.csv")
for d in (r, w): d["t0"] = d["t0"].round(3)
key = ["attack", "window_s", "t0"]
w = w.sort_values(key + ["win"]).reset_index(drop=True)
w["rid"] = w.groupby(key).ngroup()
print("runs in windows file:", w.rid.nunique(), " rows in runs file:", len(r), " unique runs there:", len(r.drop_duplicates(key)))

hit = w[w["state"].isin(["limited", "blocked"])].groupby(key).first().reset_index()
dec = hit[key + ["rid", "win", "t_s"]].rename(columns={"win": "k", "t_s": "dec_t"})
m = dec.merge(r.drop_duplicates(key)[key + ["decision_s", "delay_s", "clock_jump_s"]], on=key, how="left")
print("runs with a decision window:", len(dec), "of", w.rid.nunique())
print("my decision time vs file decision_s: max abs diff", round((m.dec_t - m.decision_s).abs().max(), 2), "s")
print("\nMEASURED time to decision (s) per attack and window length")
print(m.groupby(["attack", "window_s"]).dec_t.describe(percentiles=[.5, .95]).round(2)[["count", "50%", "95%", "max"]].to_string())

w2 = w[w.window_s == 2]
A = np.c_[np.ones(len(w2)), w2.total_flows]
cr, *_ = np.linalg.lstsq(A, w2.read_s, rcond=None)
cs, *_ = np.linalg.lstsq(A, w2.score_s, rcond=None)
print(f"\nread_s  = {cr[0]:.3f} + {cr[1]*1000:.3f} ms/flow * flows   (residual sd {(w2.read_s - A @ cr).std():.2f} s)")
print(f"score_s = {cs[0]:.3f} + {cs[1]*1000:.3f} ms/flow * flows")

tr = w[(w.window_s == 2) & (w.rid % 2 == 1)]
B = np.c_[np.ones(len(tr)), tr.total_flows]
pr, *_ = np.linalg.lstsq(B, tr.read_s, rcond=None); ps, *_ = np.linalg.lstsq(B, tr.score_s, rcond=None)
rows = []
for _, d in dec[(dec.window_s == 2) & (dec.rid % 2 == 0)].iterrows():
    g = w[(w.rid == d.rid) & (w.win <= d.k)]
    pred = sum(2 + (pr[0] + pr[1] * f) + (ps[0] + ps[1] * f) for f in g.total_flows)
    rows.append({"attack": d.attack, "k_windows": int(d.k), "measured_s": d.dec_t, "predicted_s": round(pred, 2)})
T = pd.DataFrame(rows)
T["abs_err_s"] = (T.measured_s - T.predicted_s).abs()
print("\nPREDICTION CHECK (fit on odd runs, test on even runs, window 2 s, uses the observed flow counts)")
print(T.groupby("attack").agg(runs=("k_windows", "count"), median_measured=("measured_s", "median"),
      median_predicted=("predicted_s", "median"), median_abs_err=("abs_err_s", "median"), max_abs_err=("abs_err_s", "max")).round(2).to_string())
T.to_csv("latency_model_check.csv", index=False)
print("\nLimits: the model takes the number of windows k and the flow counts as given; it does not predict k.")
