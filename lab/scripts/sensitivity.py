"""Operating-boundary map for the knock-response rules (always-on, no gates): window length W and target threshold T.
Main setting (W=30 s, T=10) was fixed before evaluation; this grid is reported as sensitivity, not used to pick a new setting."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
import backstop as B
M = manifest(); FAM = dict(zip(M.run_id, M.technique))
E = pd.read_csv("/home/claude/lab/results/manifest_evasive.csv"); EV = dict(zip(E.iloc[:, 0], E.iloc[:, 1]))
LOCAL = {f"10.0.0.{i}" for i in range(2, 8)}
caps = list(M.run_id) + list(EV) + ["BENIGN_ONLY", "BUSY_ONLY"]
PK = {r: packets(r) for r in caps}
rows = []
for W in [15, 30, 60, 120, 300]:
    for T in [5, 10, 20]:
        B.W = W; B.T_TCP = T; B.T_UDP = T
        for r in caps:
            pk = PK[r]; F = B.window_features(pk, pk.ts.min())
            res = F.apply(B.classify, axis=1, result_type="expand"); F["scan"] = res[0].astype(bool); F["fam"] = res[1]
            a = F[(F.host == ATT) & F.scan]; fam = a.fam.mode()[0] if len(a) else None
            ben = F[F.host.isin(LOCAL) & F.scan]
            kind = "std" if r in FAM else ("evasive" if r in EV else "benign")
            rows.append(dict(W=W, T=T, capture=r, kind=kind, variant=FAM.get(r, EV.get(r, r)), detected=len(a) > 0, family=fam,
                             benign_host_alarm_windows=len(ben), host_windows=int(F.host.isin(LOCAL).sum())))
        print(W, T, flush=True)
R = pd.DataFrame(rows); R.to_csv("/home/claude/lab/results/sensitivity_by_capture.csv", index=False)
R["ok"] = R.family == R.variant
R.loc[R.kind == "evasive", "ok"] = R.family == "SYN"
std = R[R.kind == "std"].groupby(["W", "T"]).ok.sum().rename("std_identified_of_100")
ev = R[R.kind == "evasive"].pivot_table(index=["W", "T"], columns="variant", values="detected", aggfunc="sum")
evn = R[R.kind == "evasive"].pivot_table(index=["W", "T"], columns="variant", values="ok", aggfunc="sum").add_suffix("_named")
al = R.groupby(["W", "T"]).benign_host_alarm_windows.sum().rename("benign_alarm_windows_all_captures")
S = pd.concat([std, ev, evn, al], axis=1); S.to_csv("/home/claude/lab/results/sensitivity_summary.csv")
pd.set_option("display.width", 250); print(S.to_string())
