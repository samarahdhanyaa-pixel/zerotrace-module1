"""Held-out-run evaluation: flow-ML vs visibility-gated backstop vs combined, for both CICFlowMeter versions.
Each run (scan episode) is tested by a model that never saw that run."""
import sys, os, json; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
from backstop import run_backstop
from sklearn.ensemble import RandomForestClassifier
RS = 0; DROP = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp", "Label", "is_scan", "is_benign", "run", "family", "y"]

def feats(df, cols=None):
    X = df.drop(columns=[c for c in DROP if c in df.columns]).select_dtypes("number")
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
    return X if cols is None else X.reindex(columns=cols, fill_value=0)

M = manifest(); RUNS = list(M.run_id); FAM = dict(zip(M.run_id, M.technique))
FL = {}
for ver in ("orig", "fixed"):
    parts = []
    for r in RUNS:
        d = flows(r, ver); d["run"] = r; d["family"] = np.where(d.is_scan, FAM[r], "BENIGN"); parts.append(d[d.is_scan | d.is_benign])
    b = flows("BENIGN_ONLY", ver); b = b[b.is_benign].copy(); b["run"] = "BENIGN_ONLY"; b["family"] = "BENIGN"
    t = pd.to_numeric(b["Flow Duration"], errors="coerce")  # time split by row order (tool writes flows in end order)
    half = len(b) // 2; b["split"] = ["train"] * half + ["test"] * (len(b) - half)
    D = pd.concat(parts + [b], ignore_index=True); D["split"] = D["split"].fillna("run"); D["y"] = (D.family != "BENIGN").astype(int)
    FL[ver] = D
COLS = {v: list(feats(FL[v]).columns) for v in FL}
COMMON = [c for c in COLS["orig"] if c in COLS["fixed"]]

def train_sets(D, held):
    tr = D[((D.run != held) & (D.split == "run")) | (D.split == "train")]
    te = D[(D.run == held)]
    return tr, te

rows = []
for ver in ("orig", "fixed"):
    D = FL[ver]; other = "fixed" if ver == "orig" else "orig"; DO = FL[other]
    for r in RUNS:
        tr, te = train_sets(D, r)
        Xtr = feats(tr, COLS[ver]); ytr = tr.y.values
        bin_rf = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(Xtr, ytr)
        te_scan = te[te.y == 1]
        res = dict(run=r, extractor=ver, technique=FAM[r], fw=M.set_index("run_id").fw[r], scan_flows=len(te_scan))
        if len(te_scan):
            Xs = feats(te_scan, COLS[ver]); p = bin_rf.predict_proba(Xs)[:, 1]
            res["flowml_detect"] = bool((p >= 0.5).any()); res["flow_recall_raw"] = round(float((p >= 0.5).mean()), 3)
            u = Xs.copy(); u["pred"] = p >= 0.5; u = u.drop_duplicates(subset=list(Xs.columns))
            res["unique_patterns"] = len(u); res["flow_recall_unique"] = round(float(u.pred.mean()), 3)
            seen = set(pd.util.hash_pandas_object(Xtr[ytr == 1], index=False))
            res["pct_patterns_seen_in_train"] = round(float(pd.util.hash_pandas_object(Xs.drop_duplicates(), index=False).isin(seen).mean()), 3)
            sc = tr[tr.y == 1]
            mc = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(sc, COLS[ver]), sc.family)
            res["flowml_family"] = pd.Series(mc.predict(Xs)).mode()[0]
        else:
            res.update(flowml_detect=False, flow_recall_raw=np.nan, unique_patterns=0, flow_recall_unique=np.nan,
                       pct_patterns_seen_in_train=np.nan, flowml_family=None)
        # confidence-triggered fallback baseline (packet fallback only when the flow model is unsure about some flow of this run)
        if len(te):
            pa = bin_rf.predict_proba(feats(te, COLS[ver]))[:, 1]
            res["confidence_trigger"] = bool(((pa > 0.2) & (pa < 0.8)).any())
        else:
            res["confidence_trigger"] = False
        # cross-extractor transfer: model trained on THIS extractor's flows, tested on the OTHER extractor's flows of the held-out run
        trc = tr; xrf = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(trc, COMMON), trc.y)
        to = DO[(DO.run == r) & (DO.y == 1)]
        res["xfer_to_other_flows"] = len(to)
        res["xfer_detect"] = bool(len(to) and xrf.predict(feats(to, COMMON)).any())
        res["xfer_recall_raw"] = round(float(xrf.predict(feats(to, COMMON)).mean()), 3) if len(to) else np.nan
        # backstop (gated by this extractor's visibility)
        pk = packets(r); fl = flows(r, ver)
        F = run_backstop(pk, fl, pk.ts.min(), gated=True); a = F[F.host == ATT]
        res["gate_open_windows"] = int(a.gate_open.sum())
        res["backstop_detect"] = bool(a.bs_scan.any())
        res["backstop_family"] = a[a.bs_scan].bs_family.mode()[0] if a.bs_scan.any() else None
        Fu = run_backstop(pk, fl, pk.ts.min(), gated=False); au = Fu[Fu.host == ATT]
        res["packet_only_detect"] = bool(au.bs_scan.any())
        res["packet_only_family"] = au[au.bs_scan].bs_family.mode()[0] if au.bs_scan.any() else None
        res["nonattacker_alarms_gated"] = int(F[(F.host != ATT) & F.bs_scan].shape[0])
        res["nonattacker_alarms_packet_only"] = int(Fu[(Fu.host != ATT) & Fu.bs_scan].shape[0])
        res["windows_total"] = len(Fu); res["windows_gate_open_all_hosts"] = int(F.gate_open.sum())
        res["combined_detect"] = res["flowml_detect"] or res["backstop_detect"]
        res["combined_family"] = res["backstop_family"] if res["backstop_detect"] else res["flowml_family"]
        rows.append(res); print(ver, r, FAM[r], res["scan_flows"], res["flowml_detect"], res["backstop_detect"], res["combined_family"], flush=True)

R = pd.DataFrame(rows); R.to_csv("/home/claude/lab/results/eval_by_run.csv", index=False)

# benign-only capture: false alarms
ben = []
for ver in ("orig", "fixed"):
    D = FL[ver]; tr = D[(D.split == "run") | (D.split == "train")]
    rf = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(tr, COLS[ver]), tr.y)
    for cap in ("BENIGN_ONLY", "BUSY_ONLY"):
        if cap == "BENIGN_ONLY": bt = D[D.split == "test"]
        else:
            if not os.path.exists(f"{LAB}/packets/BUSY_ONLY.parquet"): continue
            bt = flows("BUSY_ONLY", ver); bt = bt[bt.is_benign]
        fp = int(rf.predict(feats(bt, COLS[ver])).sum())
        pk = packets(cap); fl = flows(cap, ver); dur_h = (pk.ts.max() - pk.ts.min()) / 3600
        F = run_backstop(pk, fl, pk.ts.min(), gated=True); Fu = run_backstop(pk, fl, pk.ts.min(), gated=False)
        ben.append(dict(capture=cap, extractor=ver, benign_test_flows=len(bt), flowml_false_alarm_flows=fp, capture_minutes=round(dur_h * 60, 1),
                        windows=len(Fu), gate_open_windows=int(F.gate_open.sum()), backstop_alarms_gated=int(F.bs_scan.sum()),
                        packet_only_alarms=int(Fu.bs_scan.sum())))
B = pd.DataFrame(ben); B.to_csv("/home/claude/lab/results/benign_false_alarms.csv", index=False); print(B.to_string(index=False))
