"""Upgrade 1: ambiguity-aware gate.
Packet analysis opens for a host+window if EITHER
  (a) visibility gate: >=10 of its packets have no exported flow (as before), OR
  (b) ambiguity gate: the flow model flags scan flows from that host in that window, but its top-two
      family probabilities (averaged over those flows) differ by less than MARGIN.
MARGIN = 0.3 was fixed before running; 0.1/0.2/0.5 are reported only as a sensitivity check."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
from backstop import run_backstop, W
from sklearn.ensemble import RandomForestClassifier
RS = 0; MARGINS = [0.1, 0.2, 0.3, 0.5]; MAIN = 0.3
DROP = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp", "Label", "is_scan", "is_benign", "run", "family", "y", "split", "t_first"]
def feats(df, cols):
    X = df.drop(columns=[c for c in DROP if c in df.columns]).select_dtypes("number")
    return X.replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32").reindex(columns=cols, fill_value=0)

M = manifest(); RUNS = list(M.run_id); FAM = dict(zip(M.run_id, M.technique)); FW = dict(zip(M.run_id, M.fw))
EXTRA = ["BENIGN_ONLY"] + (["BUSY_ONLY"] if os.path.exists("/home/claude/lab/packets/BUSY_ONLY.parquet") else [])
PK = {r: packets(r) for r in RUNS + EXTRA}

def first_seen(fl, pk):
    """time of the first packet of each flow's connection key (robust to the tools' different timestamp formats)"""
    k = pd.Series(pkt_key(pk), index=pk.index); t = pk.ts.groupby(k).min()
    return pd.Series(flow_key(fl), index=fl.index).map(t)

def load(ver):
    parts = []
    for r in RUNS:
        d = flows(r, ver); d = d[d.is_scan | d.is_benign].copy(); d["run"] = r; d["family"] = np.where(d.is_scan, FAM[r], "BENIGN")
        d["t_first"] = first_seen(d, PK[r]); parts.append(d)
    b = flows("BENIGN_ONLY", ver); b = b[b.is_benign].copy(); b["run"] = "BENIGN_ONLY"; b["family"] = "BENIGN"
    b["t_first"] = first_seen(b, PK["BENIGN_ONLY"]); half = len(b) // 2; b["split"] = ["train"] * half + ["test"] * (len(b) - half)
    D = pd.concat(parts + [b], ignore_index=True); D["split"] = D["split"].fillna("run"); D["y"] = (D.family != "BENIGN").astype(int)
    return D

def decide(F, amb_windows, margin_key):
    """F: backstop table (ungated rules) for all hosts; returns per-host family decision using both gates."""
    F = F.copy()
    F["amb_gate"] = [(h, w) in amb_windows.get(margin_key, set()) for h, w in zip(F.host, F.win)]
    F["any_gate"] = F.gate_open | F.amb_gate
    F["fires"] = F.any_gate & F.bs_scan
    return F

def main():
    rows, ben_rows = [], []
    for ver in ("orig", "fixed"):
        D = load(ver); cols = list(feats(D.head(5), None if False else list(D.drop(columns=[c for c in DROP if c in D.columns]).select_dtypes("number").columns)).columns)
        for r in RUNS + EXTRA:
            if r == "BENIGN_ONLY":
                tr = D[(D.split == "run") | (D.split == "train")]; te = D[D.split == "test"]
            elif r == "BUSY_ONLY":
                tr = D[(D.split == "run") | (D.split == "train")]; te = flows(r, ver); te = te[te.is_benign].copy(); te["t_first"] = first_seen(te, PK[r])
            else:
                tr = D[((D.run != r) & (D.split == "run")) | (D.split == "train")]; te = D[D.run == r]
            b = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(tr, cols), tr.y)
            sc = tr[tr.y == 1]; mc = RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=RS).fit(feats(sc, cols), sc.family)
            pk = PK[r]; t0 = pk.ts.min()
            amb = {m: set() for m in MARGINS}; ml_votes = []
            if len(te):
                Xt = feats(te, cols); p = b.predict_proba(Xt)[:, 1]; flag = te[p >= 0.5]
                if len(flag):
                    P = pd.DataFrame(mc.predict_proba(feats(flag, cols)), columns=mc.classes_, index=flag.index)
                    flag = flag.assign(win=((flag.t_first - t0) // W).astype("Int64"), pred=P.idxmax(axis=1))
                    ml_votes = list(flag[flag["Src IP"] == ATT].pred)
                    for (h, w), idx in flag.groupby(["Src IP", "win"]).groups.items():
                        mean = P.loc[idx].mean().sort_values(ascending=False)
                        gap = mean.iloc[0] - (mean.iloc[1] if len(mean) > 1 else 0)
                        for m in MARGINS:
                            if gap < m: amb[m].add((h, int(w)))
            F = run_backstop(pk, flows(r, ver), t0, gated=False)
            for m in MARGINS:
                G = decide(F, amb, m)
                if r in EXTRA:
                    ben_rows.append(dict(capture=r, extractor=ver, margin=m, windows=len(G), packet_windows_opened=int(G.any_gate.sum()), alarms=int(G.fires.sum())))
                    continue
                a = G[G.host == ATT]
                fam = a[a.fires].bs_family.mode()[0] if a.fires.any() else (pd.Series(ml_votes).mode()[0] if ml_votes else None)
                rows.append(dict(extractor=ver, margin=m, run=r, technique=FAM[r], fw=FW[r], family=fam, correct=fam == FAM[r],
                                 vis_gate_windows=int(a.gate_open.sum()), amb_gate_windows=int(a.amb_gate.sum()),
                                 packet_windows_all_hosts=int(G.any_gate.sum()), windows_all_hosts=len(G),
                                 nonattacker_alarms=int(G[(G.host != ATT) & G.fires].shape[0])))
            print(ver, r, flush=True)

    R = pd.DataFrame(rows); R.to_csv("/home/claude/lab/results/ambiguity_gate_by_run.csv", index=False)
    B = pd.DataFrame(ben_rows); B.to_csv("/home/claude/lab/results/ambiguity_gate_benign.csv", index=False)
    S = R.groupby(["extractor", "margin"]).agg(correct=("correct", "sum"), runs=("run", "count"),
            runs_amb_gate=("amb_gate_windows", lambda s: (s > 0).sum()), packet_windows=("packet_windows_all_hosts", "sum"),
            all_windows=("windows_all_hosts", "sum"), nonattacker_alarms=("nonattacker_alarms", "sum")).reset_index()
    S["packet_window_share"] = (S.packet_windows / S.all_windows).round(3)
    S.to_csv("/home/claude/lab/results/ambiguity_gate_summary.csv", index=False)
    pd.set_option("display.width", 220); print(S.to_string(index=False)); print(B.to_string(index=False))
    print(R[(R.margin == MAIN)].groupby(["extractor", "technique", "fw"]).correct.sum().unstack().to_string())

if __name__ == "__main__":
    main()
