"""Fair comparison of packet-fallback triggers + measured runtime cost.
Session two-fold: train on repeats 1-5 -> test 6-10, train on 6-10 -> test 1-5 (every run tested once, never by a model
that saw its recording session's twin runs from the same half).
Triggers for packet analysis per (host, 30 s window):
  conf : detection-confidence trigger (some flow of the host in the window has scan probability in (0.2, 0.8))
  vis  : visibility gate (>=10 packets with no exported flow)
  amb  : ambiguity gate (flagged flows, top-two family probabilities differ by < 0.3)
Cost: measured wall time of our Python prototype (one core): packet-flow matching needed by the visibility gate runs on
ALL packets; knock-response feature extraction runs only on packets of open windows."""
import sys, time; sys.path.insert(0, "/home/claude/lab/scripts")
import ambiguity as A
from ambiguity import *
from backstop import window_features, classify, gate_counts, GATE_MIN_UNMATCHED
REP = dict(zip(A.M.run_id, A.M.rep)); MARGIN = 0.3; LO, HI = 0.2, 0.8
FOLDS = [([1, 2, 3, 4, 5], range(6, 11)), ([6, 7, 8, 9, 10], range(1, 6))]

def wf(pk, t0):
    F = window_features(pk, t0)
    if len(F): res = F.apply(classify, axis=1, result_type="expand"); F["bs_scan"] = res[0].astype(bool); F["bs_family"] = res[1]
    return F

def tm(f, *a):
    t = time.perf_counter(); r = f(*a); return r, time.perf_counter() - t

def subset(pk, t0, open_set):
    if not open_set: return pk.iloc[0:0]
    w = ((pk.ts - t0) // W).astype(int)
    s = pd.Series(list(zip(pk.src, w)), index=pk.index).isin(open_set) | pd.Series(list(zip(pk.dst, w)), index=pk.index).isin(open_set)
    return pk[s.values]

rows, ben = [], []
for SEED in [0, 1, 2, 3, 4]:
  for ver in ("orig", "fixed"):
      D = A.load(ver); D["rep"] = D.run.map(REP)
      cols = list(D.drop(columns=[c for c in A.DROP + ["rep"] if c in D.columns]).select_dtypes("number").columns)
      for fi, (trreps, tereps) in enumerate(FOLDS):
          tr = D[((D.split == "run") & D.rep.isin(trreps)) | (D.split == "train")]
          b = RandomForestClassifier(n_estimators=100, n_jobs=4, random_state=SEED).fit(A.feats(tr, cols), tr.y)
          sc = tr[tr.y == 1]; mc = RandomForestClassifier(n_estimators=100, n_jobs=4, random_state=SEED).fit(A.feats(sc, cols), sc.family)
          tests = [x for x in A.RUNS if REP[x] in tereps] + []
          for r in tests:
              pk = A.PK[r]; t0 = pk.ts.min(); fl = flows(r, ver)
              if r in A.RUNS: te = D[D.run == r]
              else:
                  te = fl[~((fl["Src IP"] == ATT) | (fl["Dst IP"] == ATT))].copy(); te["t_first"] = A.first_seen(te, pk)
                  if r == "BENIGN_ONLY": te = te.iloc[len(te) // 2:]
              t = time.perf_counter(); Xt = A.feats(te, cols); p = b.predict_proba(Xt)[:, 1] if len(te) else np.array([]); t_ml = time.perf_counter() - t
              win = ((te.t_first - t0) // W).astype("Int64") if len(te) else pd.Series(dtype="Int64")
              cm = (p > LO) & (p < HI) & win.notna().values if len(te) else None
              conf = set(zip(te["Src IP"][cm], win[cm].astype(int))) if len(te) else set()
              amb, votes = set(), []
              flag = te[p >= 0.5] if len(te) else te
              if len(flag):
                  P = pd.DataFrame(mc.predict_proba(A.feats(flag, cols)), columns=mc.classes_, index=flag.index)
                  votes = list(P.idxmax(axis=1)[flag["Src IP"] == ATT])
                  for (h, w), idx in flag.assign(win=win[p >= 0.5]).dropna(subset=["win"]).groupby(["Src IP", "win"]).groups.items():
                      m = P.loc[idx].mean().sort_values(ascending=False); gap = m.iloc[0] - (m.iloc[1] if len(m) > 1 else 0)
                      if gap < MARGIN: amb.add((h, int(w)))
              ml = pd.Series(votes).mode()[0] if votes else None
              G, t_gate = tm(gate_counts, pk, fl, t0)
              F, t_all = tm(wf, pk, t0)
              F = F.merge(G, on=["host", "win"], how="left").fillna({"unmatched": 0})
              F["vis"] = F.unmatched >= GATE_MIN_UNMATCHED
              keys = list(zip(F.host, F.win)); F["conf"] = [k in conf for k in keys]; F["amb"] = [k in amb for k in keys]
              # windows where the attacker scans but the exporter wrote NO attacker flow at all (invisible to any flow-side trigger)
              fa = fl[(fl["Src IP"] == ATT) | (fl["Dst IP"] == ATT)]
              fw_att = set(((A.first_seen(fa, pk) - t0) // W).dropna().astype(int)) if len(fa) else set()
              res = dict(seed=SEED, extractor=ver, run=r, technique=FAM.get(r, "BENIGN"), fw=FW.get(r, ""), windows=len(F), t_ml=t_ml, t_gate=t_gate, t_all=t_all,
                         pkts=len(pk))
              for name, mask in [("conf", F.conf), ("vis", F.vis), ("visamb", F.vis | F.amb), ("all3", F.vis | F.amb | F.conf), ("always", pd.Series(True, index=F.index))]:
                  op = set(k for k, o in zip(keys, mask) if o)
                  sub = subset(pk, t0, op); _, t_sub = tm(wf, sub, t0) if len(sub) else (None, 0.0)
                  fires = mask & F.bs_scan; a = F[(F.host == ATT)]
                  fam = a[fires[a.index]].bs_family.mode()[0] if fires[a.index].any() else ml
                  res.update({f"{name}_windows": int(mask.sum()), f"{name}_pkts": len(sub), f"{name}_t": t_sub + (t_gate if name in ("vis", "visamb", "all3") else 0.0),
                              f"{name}_ok": fam == FAM.get(r), f"{name}_benign_alarms": int((fires & (F.host != ATT)).sum())})
              res["flow_ok"] = ml == FAM.get(r)
              att = F[F.host == ATT]
              silent = att[att.bs_scan & ~att.win.isin(fw_att)]
              res.update(silent_windows=len(silent), silent_vis=int(silent.vis.sum()), silent_conf=int(silent.conf.sum()))
              rows.append(res); print(ver, fi, r, flush=True)
R = pd.DataFrame(rows); R.to_csv("/home/claude/lab/results/gate_compare_seeds.csv", index=False)
print("DONE")
