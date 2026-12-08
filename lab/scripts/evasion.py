"""Upgrade 3: do the flow model and the knock-response backstop still work against scans they never trained on?
Models are trained on ALL standard Nmap runs (R001-R100) + benign; tested on slow, fragmented, decoy, masscan and zmap runs."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
from backstop import run_backstop, W
from visibility import audit
from sklearn.ensemble import RandomForestClassifier
RS = 0; CLIENTS = {"10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}
DROP = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp", "Label", "is_scan", "is_benign", "run", "family", "y", "split"]
def feats(df, cols):
    X = df.drop(columns=[c for c in DROP if c in df.columns]).select_dtypes("number")
    return X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32").reindex(columns=cols, fill_value=0)
M = manifest(); FAM = dict(zip(M.run_id, M.technique)); EV = pd.read_csv(f"{LAB}/results/manifest_evasive.csv")
rows, vis = [], []
for ver in ("orig", "fixed"):
    parts = []
    for r in M.run_id:
        d = flows(r, ver); d = d[d.is_scan | d.is_benign].copy(); d["family"] = np.where(d.is_scan, FAM[r], "BENIGN"); parts.append(d)
    b = flows("BENIGN_ONLY", ver); b = b[b.is_benign].copy(); b["family"] = "BENIGN"; parts.append(b.iloc[: len(b) // 2])
    D = pd.concat(parts, ignore_index=True); D["y"] = (D.family != "BENIGN").astype(int)
    cols = list(D.drop(columns=[c for c in DROP if c in D.columns]).select_dtypes("number").columns)
    bin_rf = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(D, cols), D.y)
    sc = D[D.y == 1]; mc = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(sc, cols), sc.family)
    for e in EV.itertuples():
        fl = flows(e.run_id, ver); pk = packets(e.run_id)
        to_vic = (fl["Src IP"] == VIC) | (fl["Dst IP"] == VIC)
        client = fl["Src IP"].isin(CLIENTS) | fl["Dst IP"].isin(CLIENTS)
        sf = fl[to_vic & ~client]                       # scan flows (attacker + any spoofed decoys)
        res = dict(extractor=ver, run=e.run_id, variant=e.variant, scan_packets_from_attacker=int((pk.src == ATT).sum()),
                   scan_flows=len(sf))
        if len(sf):
            p = bin_rf.predict_proba(feats(sf, cols))[:, 1]
            res.update(flowml_detect=bool((p >= 0.5).any()), flow_recall=round(float((p >= 0.5).mean()), 3))
            fa = sf[(p >= 0.5)]
            res["flowml_family"] = pd.Series(mc.predict(feats(fa, cols))).mode()[0] if len(fa) else None
        else:
            res.update(flowml_detect=False, flow_recall=np.nan, flowml_family=None)
        F = run_backstop(pk, fl, pk.ts.min(), gated=False)
        G = run_backstop(pk, fl, pk.ts.min(), gated=True)
        a = F[F.host == ATT]
        res["packet_rules_detect"] = bool(a.bs_scan.any())
        res["packet_rules_family"] = a[a.bs_scan].bs_family.mode()[0] if a.bs_scan.any() else None
        res["visibility_gate_opened"] = bool(G[G.host == ATT].gate_open.any())
        res["other_hosts_flagged"] = sorted(set(F[(F.host != ATT) & F.bs_scan].host))
        res["clients_flagged"] = int(F[F.host.isin(CLIENTS) & F.bs_scan].shape[0])
        rows.append(res); print(ver, e.run_id, e.variant, res["flowml_detect"], res["packet_rules_family"], flush=True)
for e in EV.itertuples():
    for ver in ("orig", "fixed", "nfstream", "argus", "netflow"):
        if os.path.exists(f"{LAB}/flows/{ver}/{e.run_id}.csv"):
            d = audit(e.run_id, ver); d.update(variant=e.variant); vis.append(d)
R = pd.DataFrame(rows); R.to_csv(f"{LAB}/results/evasion_by_run.csv", index=False)
V = pd.DataFrame(vis); V.to_csv(f"{LAB}/results/evasion_visibility.csv", index=False)
pd.set_option("display.width", 250)
print(R.groupby(["extractor", "variant"]).agg(runs=("run", "count"), flows=("scan_flows", "median"), flowml_det=("flowml_detect", "sum"),
      flow_recall=("flow_recall", "median"), flowml_fam=("flowml_family", lambda s: ",".join(sorted(set(map(str, s))))),
      pkt_det=("packet_rules_detect", "sum"), pkt_fam=("packet_rules_family", lambda s: ",".join(sorted(set(map(str, s))))),
      gate=("visibility_gate_opened", "sum"), clients_flagged=("clients_flagged", "sum")).to_string())
if len(V):
    V["tgt_pct"] = (V.targets_in_flows / V.targets_knocked * 100).round(0)
    print(V.pivot_table(index="variant", columns="extractor", values="tgt_pct", aggfunc="median").to_string())
