import pandas as pd, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt, numpy as np
S = pd.read_csv("/home/claude/lab/results/visibility_summary.csv")
COL = {"orig": "#257de0", "fixed": "#f47230", "nfstream": "#00b894", "argus": "#f2a600", "netflow": "#ee7fac"}
NAME = {"orig": "CICFlowMeter original", "fixed": "CICFlowMeter corrected", "nfstream": "NFStream", "argus": "Argus", "netflow": "NetFlow v9 (softflowd)"}
techs = ["SYN", "Connect", "Version", "UDP", "IPproto"]
fig, axes = plt.subplots(1, 2, figsize=(12, 4.0), sharey=True)
for ax, fw in zip(axes, ["FW_OFF", "FW_ON"]):
    x = np.arange(len(techs)); w = 0.16
    for i, ver in enumerate(["orig", "fixed", "nfstream", "argus", "netflow"]):
        v = [S[(S.technique == t) & (S.fw == fw) & (S.extractor == ver)].pipe(lambda d: (d.targets_in_flows / d.targets).median() * 100) for t in techs]
        b = ax.bar(x + (i - 2) * (w + 0.01), v, w, color=COL[ver], label=NAME[ver], edgecolor="white", linewidth=1)
        for xi, vi in zip(x + (i - 2) * (w + 0.01), v):
            if vi < 95: ax.text(xi, vi + 2, f"{vi:.0f}%", ha="center", va="bottom", fontsize=6.5, color="#333333", rotation=90)
    ax.set_xticks(x); ax.set_xticklabels(techs); ax.set_title("Firewall " + ("off" if fw == "FW_OFF" else "on"), fontsize=10, color="#222222")
    ax.set_ylim(0, 115); ax.grid(axis="y", color="#e6e6e6", linewidth=0.8); ax.set_axisbelow(True)
    for s in ["top", "right"]: ax.spines[s].set_visible(False)
    for s in ["left", "bottom"]: ax.spines[s].set_color("#bbbbbb")
    ax.tick_params(colors="#444444", labelsize=9)
axes[0].set_ylabel("Knocked ports / protocols still\nidentifiable in flow records (%)", fontsize=9, color="#333333")
h, l = axes[0].get_legend_handles_labels(); fig.legend(h, l, loc="lower center", ncol=5, frameon=False, fontsize=8.5)
fig.suptitle("How much of each Nmap scan survives into flow records (median over 10 runs; unlabelled bars ≥ 95%)", fontsize=11, color="#111111")
fig.tight_layout(rect=(0, 0.06, 1, 0.95)); fig.savefig("/home/claude/lab/results/fig_visibility.png", dpi=200); print("saved")
