"""Cross-exporter generalisation (binary scan detection).
Only three fields exist in all five exporters' records: protocol, forward packets, backward packets.
Train an RF on exporter A (repeats 1-5 + first half of the normal benign capture), test on exporter B (repeats 6-10, busy capture).
Diagonal = same exporter. Also a richer-feature check between the two CICFlowMeter versions (shared columns)."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
from sklearn.ensemble import RandomForestClassifier
EXP = ["orig", "fixed", "nfstream", "argus", "netflow"]; F3 = ["Protocol", "Total Fwd Packet", "Total Bwd packets"]
M = manifest(); REP = dict(zip(M.run_id, M.rep)); FAM = dict(zip(M.run_id, M.technique)); FW = dict(zip(M.run_id, M.fw))
CL = {"10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}
def lab(d, r):
    d = d.copy(); d["run"] = r; d["scan"] = (d["Src IP"] == ATT) | (d["Dst IP"] == ATT)
    d["ben"] = ~d.scan & (d["Src IP"].isin(CL) | d["Dst IP"].isin(CL)); return d[d.scan | d.ben]
def X(d, cols): return d[cols].apply(pd.to_numeric, errors="coerce").fillna(0).astype("float32")
DATA = {}
for e in EXP:
    parts = [lab(flows(r, e), r) for r in M.run_id]
    b = lab(flows("BENIGN_ONLY", e), "BENIGN_ONLY"); h = len(b) // 2
    DATA[e] = dict(train=pd.concat([p for p in parts if len(p) and REP[p.run.iloc[0]] <= 5] + [b.iloc[:h]]),
                   test=pd.concat([p for p in parts if len(p) and REP[p.run.iloc[0]] >= 6]), busy=lab(flows("BUSY_ONLY", e), "BUSY_ONLY"))
rows = []
for a in EXP:
    tr = DATA[a]["train"]; m = RandomForestClassifier(n_estimators=100, n_jobs=4, random_state=0).fit(X(tr, F3), tr.scan)
    for bx in EXP:
        te = DATA[bx]["test"]; p = m.predict(X(te, F3)); te = te.assign(pred=p)
        sc = te[te.scan]; runs = sc.groupby("run").pred.any()
        bz = DATA[bx]["busy"]; fa = m.predict(X(bz, F3))
        per = sc.groupby(sc.run.map(FAM)).pred.mean().round(3).to_dict()
        rows.append(dict(train=a, test=bx, episodes_detected=int(runs.sum()), episodes=len(M[M.rep >= 6]), scan_record_recall=round(float(sc.pred.mean()), 3),
                         busy_false_alarm_rate=round(float(fa.mean()), 4), busy_records=len(bz), **{f"recall_{k}": v for k, v in per.items()}))
    print(a, flush=True)
R = pd.DataFrame(rows); R.to_csv("/home/claude/lab/results/xexporter.csv", index=False)
pd.set_option("display.width", 250); print(R.to_string(index=False))
print(R.pivot(index="train", columns="test", values="scan_record_recall").loc[EXP, EXP])
print(R.pivot(index="train", columns="test", values="episodes_detected").loc[EXP, EXP])
print(R.pivot(index="train", columns="test", values="busy_false_alarm_rate").loc[EXP, EXP])
