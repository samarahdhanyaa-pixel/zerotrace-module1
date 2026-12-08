import pandas as pd, numpy as np, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
cm = pd.read_csv("/home/claude/lab/m2/results/confusion_RF.csv", index_col=0).values
names = ["Normal", "Busy", "Glitch", "Attack"]
rown = cm / cm.sum(axis=1, keepdims=True)
cmap = LinearSegmentedColormap.from_list("blue", ["#ffffff", "#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"])
fig, (ax, ax2) = plt.subplots(1, 2, figsize=(11, 4.2), gridspec_kw={"width_ratios": [1, 1.15]})
ax.imshow(rown, cmap=cmap, vmin=0, vmax=1)
for i in range(4):
    for j in range(4):
        ax.text(j, i, f"{cm[i, j]}\n({rown[i, j]*100:.0f}%)", ha="center", va="center", fontsize=8.5,
                color="white" if rown[i, j] > 0.55 else "#222222")
ax.set_xticks(range(4)); ax.set_xticklabels(names); ax.set_yticks(range(4)); ax.set_yticklabels(names)
ax.set_xlabel("Model said", fontsize=9); ax.set_ylabel("What really happened", fontsize=9)
ax.set_title("Random forest, unseen repeat (10 s windows)", fontsize=10)
for s in ax.spines.values(): s.set_visible(False)
ax.set_xticks(np.arange(-.5, 4, 1), minor=True); ax.set_yticks(np.arange(-.5, 4, 1), minor=True)
ax.grid(which="minor", color="white", linewidth=2); ax.tick_params(which="minor", length=0)
na = {"Normal": 2.0, "Busy": 95.0, "Glitch": 11.1, "Attack": 91.7}
s = pd.read_json("/home/claude/lab/m2/results/summary.json", typ="series")["naive_alarm_rate"]
vals = [s["NORMAL"] * 100, s["BUSY"] * 100, s["GLITCH"] * 100, s["ATTACK"] * 100]
b = ax2.bar(names, vals, color="#257de0", width=0.55, edgecolor="white")
for x, v in zip(range(4), vals): ax2.text(x, v + 2, f"{v:.0f}%", ha="center", fontsize=9, color="#222222")
ax2.set_ylim(0, 110); ax2.set_ylabel("Windows where it fired (%)", fontsize=9)
ax2.set_title("A naive 'many failures = problem' alarm", fontsize=10)
ax2.grid(axis="y", color="#e6e6e6"); ax2.set_axisbelow(True)
for sp in ["top", "right"]: ax2.spines[sp].set_visible(False)
for sp in ["left", "bottom"]: ax2.spines[sp].set_color("#bbbbbb")
fig.suptitle("Glitch or Hack? 60 lab episodes, 314 windows", fontsize=11)
fig.tight_layout(); fig.savefig("/home/claude/lab/m2/results/fig_glitch_or_hack.png", dpi=200); print("ok")
