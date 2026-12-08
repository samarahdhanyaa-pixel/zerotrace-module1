# ===================== NEW CELL A: cross-release transfer =====================
# Train on one release, test the held-out episode in the OTHER release (and same-release for comparison).
import re
SYN = {"totalfwdpackets":"totalfwdpacket","totalbackwardpackets":"totalbwdpackets","totallengthoffwdpackets":"totallengthoffwdpacket",
 "totallengthofbwdpackets":"totallengthofbwdpacket","minpacketlength":"packetlengthmin","maxpacketlength":"packetlengthmax",
 "avgfwdsegmentsize":"fwdsegmentsizeavg","avgbwdsegmentsize":"bwdsegmentsizeavg","fwdavgbytesbulk":"fwdbytesbulkavg",
 "fwdavgpacketsbulk":"fwdpacketbulkavg","fwdavgbulkrate":"fwdbulkrateavg","bwdavgbytesbulk":"bwdbytesbulkavg",
 "bwdavgpacketsbulk":"bwdpacketbulkavg","bwdavgbulkrate":"bwdbulkrateavg","initwinbytesforward":"fwdinitwinbytes",
 "initwinbytesbackward":"bwdinitwinbytes","actdatapktfwd":"fwdactdatapkts","minsegsizeforward":"fwdsegsizemin","cweflagcount":"cwrflagcount"}
def norm(c):
    k = re.sub(r"[^a-z0-9]", "", c.lower()); return SYN.get(k, k)
Xo, mo = T["ORIGINAL"]; Xc, mc = T["CORRECTED"]
co = {norm(c): c for c in Xo.columns}; cc = {norm(c): c for c in Xc.columns}
common = sorted(set(co) & set(cc))
print(len(common), "shared features")
print("only in ORIGINAL :", sorted(co[k] for k in set(co) - set(cc)))
print("only in CORRECTED:", sorted(cc[k] for k in set(cc) - set(co)))
A = {"ORIGINAL": Xo.rename(columns={co[k]: k for k in common})[common],
     "CORRECTED": Xc.rename(columns={cc[k]: k for k in common})[common]}
M = {"ORIGINAL": mo, "CORRECTED": mc}
rows = []
for src in ["ORIGINAL", "CORRECTED"]:
    for dst in ["ORIGINAL", "CORRECTED"]:
        for e in sorted(M[dst].episode.dropna().unique()):
            tr = M[src].index[~M[src].index.isin(BEN_TEST[src]) & (M[src].episode != e)]
            rf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=RS).fit(A[src].loc[tr], M[src].loc[tr, "y"])
            te = M[dst].index[M[dst].episode == e]; ben = M[dst].index[M[dst].index.isin(BEN_TEST[dst])]
            rows.append({"train_on": src, "test_on": dst, "episode": e, "family": FAM[e], "test_patterns": len(te),
                         "recall": round(float(rf.predict(A[dst].loc[te]).mean()), 3),
                         "benign_false_alerts": int(rf.predict(A[dst].loc[ben]).sum()), "benign_tested": len(ben)})
XR = pd.DataFrame(rows)
display(XR.pivot_table(index=["family", "episode"], columns=["train_on", "test_on"], values="recall"))
display(XR.groupby(["train_on", "test_on"]).agg(mean_benign_false_alerts=("benign_false_alerts", "mean"), benign_tested=("benign_tested", "first")))
XR.to_csv("/content/drive/MyDrive/ZeroTrace/module1_cross_release.csv", index=False)
print("ROWS:", len(XR))   # DONE CHECK: ROWS: 28

# ===================== NEW CELL B: simple non-ML rule baseline =====================
# Rule written BEFORE seeing results: a flow is a scan if it is short (<= 4 packets),
# carries no forward payload, and lasts under 1 second.
def rule_pred(Xn):
    pk = Xn["totalfwdpacket"] + Xn["totalbwdpackets"]
    return ((pk <= 4) & (Xn["totallengthoffwdpacket"] == 0) & (Xn["flowduration"] < 1_000_000)).astype(int)
rr = []
for name in ["ORIGINAL", "CORRECTED"]:
    Xn, m = A[name], M[name]; p = rule_pred(Xn)
    ben = m.index[m.index.isin(BEN_TEST[name])]
    for e in sorted(m.episode.dropna().unique()):
        te = m.index[m.episode == e]
        rr.append({"version": name, "episode": e, "family": FAM[e], "rule_recall": round(float(p.loc[te].mean()), 3)})
    rr.append({"version": name, "episode": "BENIGN_TEST", "family": "-", "rule_recall": round(float(p.loc[ben].mean()), 4)})
RB = pd.DataFrame(rr); display(RB)   # for BENIGN_TEST the number is the false-alarm RATE
RB.to_csv("/content/drive/MyDrive/ZeroTrace/module1_rule_baseline.csv", index=False)
print("ROWS:", len(RB))   # DONE CHECK: ROWS: 16

# ===================== NEW CELL C: 95% confidence intervals (Wilson) for LOEO recall =====================
def wilson(k, n, z=1.96):
    if n == 0: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - h) / d, 3), round((c + h) / d, 3))
ci = []
for name, (X, m) in T.items():
    for e in sorted(m.episode.dropna().unique()):
        tr = m.index[~m.index.isin(BEN_TEST[name]) & (m.episode != e)]
        rf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=RS).fit(X.loc[tr], m.loc[tr, "y"])
        te = m.index[m.episode == e]; k = int(rf.predict(X.loc[te]).sum()); n = len(te)
        lo, hi = wilson(k, n)
        ci.append({"version": name, "episode": e, "family": FAM[e], "caught": k, "patterns": n, "recall": round(k / n, 3), "ci_low": lo, "ci_high": hi})
CI = pd.DataFrame(ci)
fam = CI.groupby(["version", "family"]).agg(caught=("caught", "sum"), patterns=("patterns", "sum")).reset_index()
fam[["ci_low", "ci_high"]] = fam.apply(lambda r: pd.Series(wilson(r.caught, r.patterns)), axis=1)
fam["recall"] = (fam.caught / fam.patterns).round(3)
display(CI); display(fam)
CI.to_csv("/content/drive/MyDrive/ZeroTrace/module1_recall_ci.csv", index=False)
print("ROWS:", len(CI))   # DONE CHECK: ROWS: 14
# ===================== NEW CELL D: alignment sensitivity (does a +-1/2 minute timing error change the story?) =====================
# Shift every attacker-victim flow's time by -2..+2 minutes on top of the chosen offset, re-assign episodes,
# and test the SAME held-out RF (trained at shift 0, without that episode) on the re-assigned flows.
SHIFTS = [-2, -1, 0, 1, 2]
DF = {"ORIGINAL": orig, "CORRECTED": corr}
def raw_X(df, cols):
    return df[cols].astype("float32").replace([np.inf, -np.inf], np.nan).fillna(0)
rows = []
for name, (X, m) in T.items():
    df = DF[name]; pair = is_pair(df)
    base = in_episode(df.loc[pair, "ts"] + pd.Timedelta(hours=OFF[name]))
    for e in sorted(m.episode.dropna().unique()):
        train = m.index[~m.index.isin(BEN_TEST[name]) & (m.episode != e)]
        rf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=RS).fit(X.loc[train], m.loc[train, "y"])
        b = set(base.index[base == e])
        for s in SHIFTS:
            ep = in_episode(df.loc[pair, "ts"] + pd.Timedelta(hours=OFF[name], minutes=s))
            idx = ep.index[ep == e]; now = set(idx)
            rec = float(rf.predict(raw_X(df.loc[idx], X.columns)).mean()) if len(idx) else np.nan
            rows.append({"version": name, "episode": e, "family": FAM[e], "shift_min": s, "flows": len(idx),
                         "same_flows_as_shift0": round(len(now & b) / max(len(now | b), 1), 3), "raw_recall": round(rec, 3)})
AL = pd.DataFrame(rows)
display(AL.pivot_table(index=["version", "family", "episode"], columns="shift_min", values="raw_recall"))
display(AL.pivot_table(index=["version", "episode"], columns="shift_min", values="flows"))
AL.to_csv("/content/drive/MyDrive/ZeroTrace/module1_alignment_sensitivity.csv", index=False)
print("ROWS:", len(AL))   # DONE CHECK: ROWS: 70
