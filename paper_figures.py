"""Result charts for the journal paper (Figures 2-4).  python paper_figures.py  -> fig2..fig4 PNG files"""
import numpy as np, pandas as pd, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy.stats import binomtest

plt.rcParams.update({"font.size": 8, "axes.labelsize": 9, "xtick.labelsize": 7, "ytick.labelsize": 7,
                     "legend.fontsize": 8, "legend.frameon": False, "savefig.dpi": 400, "savefig.bbox": "tight",
                     "axes.spines.top": False, "axes.spines.right": False})
BLUE, GREY, INK = "#0B5CAD", "#6B6B6B", "#1A1A1A"

# Figure 2: time to block
s = pd.read_csv("speed_attacks.csv")
fig, ax = plt.subplots(figsize=(3.5, 2.4))
for cfg, lab, c, ls in [("fast", "Low-latency", BLUE, "-"), ("current", "Baseline", GREY, "--")]:
    x = s[s.cfg == cfg].block_s; v = np.sort(x.dropna()); n = len(x)
    ax.step(np.r_[0, v, 20.5], np.r_[0, np.arange(1, len(v) + 1) / n * 100, len(v) / n * 100], where="post",
            color=c, ls=ls, lw=1.5, label=lab)
ax.axvline(2, color=INK, lw=0.6); ax.text(2.25, 6, "2 s target", fontsize=7, color=INK)
ax.set(xlim=(0, 20.5), ylim=(0, 104), xlabel="Time from attack start to block (s)", ylabel="Attack runs blocked (%)")
ax.legend(loc="center right"); fig.savefig("fig2_time_to_block.png"); plt.close(fig)

# Figure 3: evasion limit (final capture version)
t = pd.read_csv("n11_table.csv"); t = t[t.policy == "current"].set_index("test")
fig, ax = plt.subplots(figsize=(3.5, 2.4))
for name, share in [("gap7", 12.5), ("best", 13.6), ("gap6", 14.3), ("gap5", 16.7)]:
    k, n = int(t.loc[name, "blocked_runs"]), int(t.loc[name, "runs"])
    ci = binomtest(k, n).proportion_ci(method="wilson")
    ax.errorbar(share, k / n * 100, yerr=[[(k / n - ci.low) * 100], [(ci.high - k / n) * 100]], fmt="o",
                color=BLUE, ms=5, capsize=3, lw=1)
    ax.annotate(f"{k}/{n}", (share, k / n * 100), textcoords="offset points", xytext=(6, -2 if k else 4), fontsize=7)
ax.set(xlim=(12, 17.4), ylim=(-5, 108), xlabel="Share of windows with an attack flow (%)", ylabel="Runs blocked (%)")
ax.set_xticks([12.5, 13.6, 14.3, 16.7]); fig.savefig("fig3_evasion.png"); plt.close(fig)

# Figure 4: trust value over one recovery run (the run closest to the median release time)
u = pd.read_csv("unblock_runs.csv"); w = pd.read_csv("unblock_windows.csv")
run = u.loc[(u.unblock_s - u.unblock_s.median()).abs().idxmin()]
g = w[w.id == run.id].sort_values("win"); t = g.done - run.t_start
tb, tu, tn = run.block_s, run.flood_s + run.unblock_s, run.flood_s + run.normal_s
fig, ax = plt.subplots(figsize=(3.5, 2.4))
ax.axvspan(0, run.flood_s, color="#E5E5E5", lw=0)
for y, lab, va in [(0.4, "0.4 block", "bottom"), (0.6, "0.6 unblock", "top"), (0.7, "0.7 rate limit", "bottom")]:
    ax.axhline(y, color=GREY, lw=0.6, ls=(0, (4, 3)))
    ax.text(50, y + (0.012 if va == "bottom" else -0.012), lab, color=GREY, fontsize=7, va=va, ha="center")
ax.step(t, g.Te, where="post", color=BLUE, lw=1.6)
for x in (tb, tu, tn):
    ax.axvline(x, color=INK, lw=0.6)
ax.text(tb + 10, 0.86, f"blocked\n{tb:.1f} s", fontsize=7)
ax.annotate("", xy=(tb, 0.90), xytext=(tb + 9.5, 0.90), arrowprops=dict(arrowstyle="-", lw=0.5, color=INK))
ax.text(tu - 2, 0.22, f"unblocked\n{tu:.0f} s", fontsize=7, ha="right")
ax.text(tn - 2, 0.04, f"full access\n{tn:.0f} s", fontsize=7, ha="right")
ax.text(run.flood_s + 1.5, 0.325, "grey: flood", fontsize=7, color=GREY)
ax.set(xlim=(-3, float(t.max()) + 3), ylim=(-0.03, 1.08), xlabel="Time from flood start (s)", ylabel="Trust value $T_e$")
fig.savefig("fig4_trust.png"); plt.close(fig)
