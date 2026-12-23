"""Why are some runs slow? Looks at the window-by-window record of the slowest SYN/UDP runs (offline)."""
import pandas as pd
pd.set_option("display.width", 220); pd.set_option("display.max_columns", 30)
w = pd.read_csv("latency_windows_v3.csv"); w["t0"] = w["t0"].round(3)
key = ["attack", "window_s", "t0"]
w = w.sort_values(key + ["win"]).reset_index(drop=True); w["rid"] = w.groupby(key).ngroup()
hit = w[w.state.isin(["limited", "blocked"])].groupby(key).first().reset_index()
dec = hit[key + ["rid", "win", "t_s"]].rename(columns={"win": "k", "t_s": "dec_t"})
fl = dec[dec.attack.isin(["syn_flood", "udp_flood"]) & (dec.window_s == 2)]
slow = fl[fl.dec_t > 10]
print(f"SYN/UDP runs with a decision: {len(fl)}; slower than 10 s: {len(slow)}")
cols = ["win", "t_s", "cap_s", "read_s", "score_s", "load1", "clock_skew_s", "total_flows", "h1_flows", "h1_strong", "state"]
for _, d in slow.sort_values("dec_t", ascending=False).head(3).iterrows():
    print(f"\n--- {d.attack}  decision at {d.dec_t:.1f} s after {int(d.k)} windows ---")
    print(w[(w.rid == d.rid) & (w.win <= d.k)][cols].round(2).to_string(index=False))
f = w[w.attack.isin(["syn_flood", "udp_flood"]) & (w.window_s == 2)]
print("\nSpearman correlation with read_s (flood windows):",
      {c: round(f.read_s.rank().corr(f[c].rank()), 2) for c in ["total_flows", "load1", "h1_pcap_bytes"] if c in f})
print("read_s above 3 s:", int((f.read_s > 3).sum()), "of", len(f), "windows;  score_s above 1 s:", int((f.score_s > 1).sum()))
print("largest |clock_skew_s| in flood windows:", round(f.clock_skew_s.abs().max(), 2))
