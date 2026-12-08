"""Module 2: Glitch or Hack? Window-level classes NORMAL / BUSY / GLITCH / ATTACK.
Test = leave-one-repeat-out (train on 4 repeats of every scenario, test on the unseen 5th)."""
import pandas as pd, numpy as np, json
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import confusion_matrix, f1_score, classification_report
from sklearn.inspection import permutation_importance
B = "/home/claude/lab/m2"; W = 10.0
M = pd.read_csv(f"{B}/results/manifest.csv")
rows = []
for e in M.itertuples():
    f = pd.read_csv(f"{B}/features/{e.ep_id}.csv")
    ov = (np.minimum(f.t_start + W, e.cond_end) - np.maximum(f.t_start, e.cond_start)).clip(lower=0) / W
    if e.label == "ATTACK":
        lab = np.where(f.attacker_pkts >= 10, "ATTACK", np.where((e.scenario == "SCAN_DURING_LOSS") & (ov >= 0.5), "GLITCH", "NORMAL"))
    else:
        lab = np.where(ov >= 0.5, e.label, "NORMAL")
    f["label"] = lab; f["episode"] = e.ep_id; f["scenario"] = e.scenario; f["rep"] = e.rep
    rows.append(f)
D = pd.concat(rows, ignore_index=True)
FEATS = [c for c in D.columns if c not in ("win", "t_start", "label", "episode", "scenario", "rep", "attacker_pkts")]
CL = ["NORMAL", "BUSY", "GLITCH", "ATTACK"]

def rule(r):   # simple hand rules, written before looking at results
    if r.max_targets_one_src >= 20: return "ATTACK"
    if r.unanswered_syn_ratio > 0.3 or r.retrans_ratio > 0.1 or r.dns_answer_ratio < 0.5 or r.rtt_p90_ms > 200: return "GLITCH"
    if r.pkts > 600: return "BUSY"
    return "NORMAL"
def naive(r):  # the 'something is wrong' alarm most dashboards have: failures up -> blame...? it can't tell which
    fails = r.rst + r.icmp_unreach + r.unanswered_syn_ratio * r.syn
    return "PROBLEM" if fails >= 10 else "OK"

pred = {k: pd.Series(index=D.index, dtype=object) for k in ("RF", "DT")}
imp = []
for k in sorted(D.rep.unique()):
    tr, te = D[D.rep != k], D[D.rep == k]
    for name, mdl in (("RF", RandomForestClassifier(n_estimators=300, random_state=0, class_weight="balanced")),
                      ("DT", DecisionTreeClassifier(max_depth=5, random_state=0, class_weight="balanced"))):
        mdl.fit(tr[FEATS], tr.label); pred[name].loc[te.index] = mdl.predict(te[FEATS])
        if name == "RF":
            pi = permutation_importance(mdl, te[FEATS], te.label, n_repeats=10, random_state=0, scoring="f1_macro")
            imp.append(pd.Series(pi.importances_mean, index=FEATS))
D["RF"] = pred["RF"]; D["DT"] = pred["DT"]; D["RULE"] = D.apply(rule, axis=1); D["NAIVE"] = D.apply(naive, axis=1)
out = {}
for k in ("RF", "DT", "RULE"):
    out[k] = dict(macro_f1=round(f1_score(D.label, D[k], average="macro"), 3),
                  per_class=classification_report(D.label, D[k], labels=CL, output_dict=True, zero_division=0))
    cm = pd.DataFrame(confusion_matrix(D.label, D[k], labels=CL), index=["true_" + c for c in CL], columns=["pred_" + c for c in CL])
    cm.to_csv(f"{B}/results/confusion_{k}.csv"); print(k, "macro-F1", out[k]["macro_f1"]); print(cm.to_string())
# naive alarm: how often does it fire for glitches vs attacks?
na = D.groupby("label").NAIVE.apply(lambda s: round((s == "PROBLEM").mean(), 3)); print("naive 'problem' alarm rate by true class:\n", na.to_string())
# per-scenario window accuracy (RF)
ps = D.assign(ok=D.RF == D.label).groupby(["scenario", "label"]).agg(windows=("ok", "size"), rf_correct=("ok", "mean")).round(3)
print(ps.to_string()); ps.to_csv(f"{B}/results/per_scenario_RF.csv")
# episode level: did the model raise ATTACK in attack episodes, and never in non-attack episodes?
ep = D.groupby(["episode", "scenario"]).agg(true_attack=("label", lambda s: (s == "ATTACK").any()), rf_attack=("RF", lambda s: (s == "ATTACK").any()),
                                            rule_attack=("RULE", lambda s: (s == "ATTACK").any())).reset_index()
eps = ep.groupby("scenario")[["true_attack", "rf_attack", "rule_attack"]].sum(); print(eps.to_string()); eps.to_csv(f"{B}/results/episode_attack_alarms.csv")
I = pd.concat(imp, axis=1).mean(axis=1).sort_values(ascending=False); I.round(4).to_csv(f"{B}/results/rf_permutation_importance.csv"); print(I.head(10).round(3).to_string())
D.to_csv(f"{B}/results/windows_with_predictions.csv", index=False)
json.dump({k: v["macro_f1"] for k, v in out.items()} | {"naive_alarm_rate": na.to_dict(), "windows": int(len(D)),
          "label_counts": D.label.value_counts().to_dict()}, open(f"{B}/results/summary.json", "w"), indent=1)
