"""How often does the capture step take much longer than its 2 s window? (offline)"""
import pandas as pd
pd.set_option("display.width", 200)
w = pd.read_csv("latency_windows_v3.csv"); w = w[w.window_s == 2]
s = w[w.cap_s > 3]
print(f"windows: {len(w)};  capture longer than 3 s: {len(s)} ({100*len(s)/len(w):.1f}%)")
print("\nby attack (count of slow-capture windows / all windows):")
print(pd.concat([s.groupby("attack").size().rename("slow"), w.groupby("attack").size().rename("all")], axis=1).fillna(0).astype(int).to_string())
print("\nwhich window number inside the run (slow-capture windows):")
print(s.win.value_counts().sort_index().head(10).to_string())
print("\nslowest 8 capture times (s):", sorted(s.cap_s.round(1), reverse=True)[:8])
print("flows in slow-capture windows (median):", s.total_flows.median(), "  in normal windows:", w[w.cap_s <= 3].total_flows.median())
