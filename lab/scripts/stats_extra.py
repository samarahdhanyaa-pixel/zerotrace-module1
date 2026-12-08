"""Paired exact McNemar tests between triggers, Wilson CIs, and packet-rule detection delay."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
import backstop as B
from scipy.stats import binomtest
def wil(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return round((c - h) / d, 3), round((c + h) / d, 3)
R = pd.read_csv("/home/claude/lab/results/gate_compare_by_run.csv"); R = R[R.technique != "BENIGN"]
out = []
for e, g in R.groupby("extractor"):
    for a, b in [("conf_ok", "visamb_ok"), ("conf_ok", "all3_ok"), ("visamb_ok", "all3_ok"), ("flow_ok", "visamb_ok"), ("flow_ok", "conf_ok")]:
        x, y = g[a].astype(bool), g[b].astype(bool); n01 = int((~x & y).sum()); n10 = int((x & ~y).sum())
        p = binomtest(min(n01, n10), n01 + n10, 0.5).pvalue if n01 + n10 else 1.0
        out.append(dict(extractor=e, a=a, b=b, a_ok=int(x.sum()), b_ok=int(y.sum()), only_b=n01, only_a=n10, p_exact=round(p, 5)))
    for c in ["flow_ok", "conf_ok", "vis_ok", "visamb_ok", "all3_ok"]:
        print(e, c, int(g[c].sum()), wil(int(g[c].sum()), len(g)))
T = pd.DataFrame(out); print(T.to_string(index=False)); T.to_csv("/home/claude/lab/results/mcnemar.csv", index=False)
# detection delay of always-on packet rules at W=30 (first scan window end minus first scan packet)
M = manifest(); rows = []
for r, fam in zip(M.run_id, M.technique):
    pk = packets(r); t0 = pk.ts.min(); F = B.window_features(pk, t0)
    res = F.apply(B.classify, axis=1, result_type="expand"); F["scan"] = res[0].astype(bool)
    a = F[(F.host == ATT) & F.scan]
    first_probe = pk[pk.src == ATT].ts.min()
    if len(a): rows.append(dict(run=r, technique=fam, delay=t0 + (a.win.min() + 1) * B.W - first_probe))
D = pd.DataFrame(rows); D.to_csv("/home/claude/lab/results/detection_delay.csv", index=False)
print(D.delay.describe().round(1)); print(D.groupby("technique").delay.median().round(1))
