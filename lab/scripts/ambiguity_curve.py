"""Robustness check for the ambiguity gate (margin 0.3 only).
(1) Learning curve on FRESH runs: train on repeats 1..k (k = 1,2,3,5), test on repeats 6-10, which were recorded
    after the method was fixed and were never used for training here.
(2) Swap: train on repeats 6-10, test on repeats 1-5.
(3) Old setting: train on repeats 1-5 only, leave-one-run-out inside them (reproduces the 50-run 49/50 setup)."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
import ambiguity as A
from ambiguity import *
REP = dict(zip(A.M.run_id, A.M.rep)); MARGIN = 0.3
SETUPS = [("k1->6-10", [1], range(6, 11), False), ("k2->6-10", [1, 2], range(6, 11), False),
          ("k3->6-10", [1, 2, 3], range(6, 11), False), ("k5->6-10", [1, 2, 3, 4, 5], range(6, 11), False),
          ("6-10->1-5", [6, 7, 8, 9, 10], range(1, 6), False), ("LOO within 1-5", [1, 2, 3, 4, 5], range(1, 6), True)]
rows = []
for ver in ("orig", "fixed"):
    D = A.load(ver); D["rep"] = D.run.map(REP)
    cols = list(D.drop(columns=[c for c in A.DROP + ["rep"] if c in D.columns]).select_dtypes("number").columns)
    FB = {}
    for name, trreps, tereps, loo in SETUPS:
        for r in [x for x in A.RUNS if REP[x] in tereps]:
            pool = (D.split == "run") & D.rep.isin(trreps) & (D.run != r)
            tr = D[pool | (D.split == "train")]; te = D[D.run == r]
            b = RandomForestClassifier(n_estimators=100, n_jobs=4, random_state=A.RS).fit(A.feats(tr, cols), tr.y)
            sc = tr[tr.y == 1]; mc = RandomForestClassifier(n_estimators=100, n_jobs=4, random_state=A.RS).fit(A.feats(sc, cols), sc.family)
            pk = A.PK[r]; t0 = pk.ts.min(); amb = set(); votes = []
            Xt = A.feats(te, cols); p = b.predict_proba(Xt)[:, 1]; flag = te[p >= 0.5]
            if len(flag):
                P = pd.DataFrame(mc.predict_proba(A.feats(flag, cols)), columns=mc.classes_, index=flag.index)
                flag = flag.assign(win=((flag.t_first - t0) // W).astype("Int64"), pred=P.idxmax(axis=1))
                votes = list(flag[flag["Src IP"] == ATT].pred)
                for (h, w), idx in flag.groupby(["Src IP", "win"]).groups.items():
                    m = P.loc[idx].mean().sort_values(ascending=False); gap = m.iloc[0] - (m.iloc[1] if len(m) > 1 else 0)
                    if gap < MARGIN: amb.add((h, int(w)))
            if r not in FB: FB[r] = run_backstop(pk, flows(r, ver), t0, gated=False)
            G = A.decide(FB[r], {MARGIN: amb}, MARGIN); a = G[G.host == ATT]
            ml = pd.Series(votes).mode()[0] if votes else None
            vis = a[a.gate_open & a.bs_scan]
            visfam = vis.bs_family.mode()[0] if len(vis) else ml
            fam = a[a.fires].bs_family.mode()[0] if a.fires.any() else ml
            rows.append(dict(setup=name, extractor=ver, run=r, rep=REP[r], technique=FAM[r], fw=FW[r], detected=bool(len(votes)),
                             flow_ok=ml == FAM[r], vis_ok=visfam == FAM[r], both_ok=fam == FAM[r], family=fam,
                             packet_windows=int(G.any_gate.sum()), windows=len(G), nonatt_alarms=int(G[(G.host != ATT) & G.fires].shape[0])))
        print(ver, name, flush=True)
R = pd.DataFrame(rows); R.to_csv("/home/claude/lab/results/ambiguity_curve_by_run.csv", index=False)
S = R.groupby(["setup", "extractor"], sort=False).agg(runs=("run", "count"), detected=("detected", "sum"), flow_ok=("flow_ok", "sum"),
        vis_ok=("vis_ok", "sum"), both_ok=("both_ok", "sum"), pw=("packet_windows", "sum"), w=("windows", "sum"), nonatt=("nonatt_alarms", "sum")).reset_index()
S["packet_share"] = (S.pw / S.w).round(3); S.to_csv("/home/claude/lab/results/ambiguity_curve_summary.csv", index=False)
pd.set_option("display.width", 220); print(S.to_string(index=False))
print(R[~R.both_ok].to_string(index=False))
