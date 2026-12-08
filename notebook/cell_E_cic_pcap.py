# ===================== NEW CELL E: run the visibility gate + packet rules on the REAL CIC-IDS2017 Friday pcap =====================
# Needs: cells 1-12 already run (orig, corr, OFF, EPISODES, WIN, ATTACKER, VICTIM, FAM, find_col)
#        and zt_cic.py uploaded to /content/drive/MyDrive/ZeroTrace/zt_cic.py
# Time: download ~5-15 min (8 GB, from the Hugging Face mirror of the CIC pcaps), processing ~5-15 min.
import os, sys, time, numpy as np, pandas as pd
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
sys.path.append("/content/drive/MyDrive/ZeroTrace"); import importlib, zt_cic as Z; importlib.reload(Z)
PCAP = "/content/cic/pcaps/Friday-WorkingHours.pcap"
if not os.path.exists(PCAP):
    !pip -q install huggingface_hub
    from huggingface_hub import hf_hub_download
    PCAP = hf_hub_download(repo_id="bencorn/CICIDS2017", filename="pcaps/Friday-WorkingHours.pcap", repo_type="dataset", local_dir="/content/cic")
print("pcap:", PCAP, f"{os.path.getsize(PCAP)/1e9:.2f} GB")
utc = lambda ts: (pd.Timestamp(ts) - pd.Timestamp("1970-01-01")) / pd.Timedelta(seconds=1)   # naive UTC -> epoch seconds

# ---- step 1: alignment check -- are the attacker->victim packets inside the thesis windows? (quick pass, ~2-4 min)
t = time.time(); pair_ts = []
for r in Z.packets(PCAP):
    if (r["src"] == ATTACKER and r["dst"] == VICTIM) or (r["src"] == VICTIM and r["dst"] == ATTACKER): pair_ts.append(r["ts"])
pair_ts = pd.to_datetime(pd.Series(pair_ts), unit="s")
mask = pd.Series(False, index=pair_ts.index)
for e, f, p, a, b in WIN: mask |= (pair_ts >= a) & (pair_ts <= b)
inside = int(mask.sum())
print(f"attacker-victim packets: {len(pair_ts):,} | inside episode windows: {inside/len(pair_ts):.1%} | {time.time()-t:.0f}s")
# DONE CHECK 1: 'inside episode windows' should be high (most PortScan packets); if it is near 0%, STOP and send me a screenshot

# ---- step 2: flow-record indexes for both releases (which packets have a matching flow record?)
T0 = utc(min(a for e, f, p, a, b in WIN) - pd.Timedelta(minutes=30)); T0 -= T0 % 30
T1 = utc(max(b for e, f, p, a, b in WIN) + pd.Timedelta(minutes=15))
IDX = {}
for name, df, tol in [("ORIGINAL", orig, 180.0), ("CORRECTED", corr, 120.0)]:      # original timestamps are whole minutes
    st = (df["ts"] + pd.Timedelta(hours=OFF[name]) - pd.Timestamp("1970-01-01")) / pd.Timedelta(seconds=1)
    keep = st.between(T0 - 900, T1 + 900)
    d = df[keep]
    dur = pd.to_numeric(d[find_col(d, ["Flow Duration", "flow_duration"])], errors="coerce").fillna(0) / 1e6
    IDX[name] = Z.FlowIndex(d[find_col(d, ["Source IP", "Src IP"])].astype(str).str.strip(), pd.to_numeric(d[find_col(d, ["Source Port", "Src Port"])], errors="coerce").fillna(-1),
                            d[find_col(d, ["Destination IP", "Dst IP"])].astype(str).str.strip(), pd.to_numeric(d[find_col(d, ["Destination Port", "Dst Port"])], errors="coerce").fillna(-1),
                            pd.to_numeric(d[find_col(d, ["Protocol", "protocol"])], errors="coerce").fillna(0), st[keep].values, dur.values, tol=tol)
    print(f"{name}: {keep.sum():,} flow records in range | covers {pd.to_datetime(st[keep].min(), unit='s')} .. {pd.to_datetime(st[keep].max(), unit='s')} UTC")
print("processing", pd.to_datetime(T0, unit="s"), "->", pd.to_datetime(T1, unit="s"), "UTC")
# DONE CHECK 2: both releases should cover the whole processing range (if ORIGINAL starts later/ends earlier, send a screenshot)

# ---- step 3: stream the packets window by window (same rules + gate as the lab, thresholds unchanged)
t = time.time(); S = Z.run(PCAP, T0, T1, IDX)
S.to_parquet("/content/drive/MyDrive/ZeroTrace/cic_backstop_windows.parquet", index=False)
print(f"{len(S):,} host-windows in {time.time()-t:.0f}s")

# ---- step 4: per-episode result (attacker windows inside each episode)
S["t"] = pd.to_datetime(S.t_start, unit="s")
rows = []
for e, f, p, a, b in WIN:
    A = S[(S.host == ATTACKER) & (S.t >= a - pd.Timedelta(seconds=29)) & (S.t <= b)]
    sc = A[A.scan]
    row = {"episode": e, "technique": f, "fw": p, "attacker_windows": len(A), "rule_scan_windows": len(sc),
           "rule_family": sc.family.mode()[0] if len(sc) else "-"}
    for name in IDX:
        op = A[A["unmatched_" + name] >= Z.GATE_MIN]; g = op[op.scan]
        row[f"gate_open_{name[:4]}"] = len(op); row[f"gated_family_{name[:4]}"] = g.family.mode()[0] if len(g) else "-"
        row[f"flows_{name[:4]}"] = int(((orig if name == "ORIGINAL" else corr).episode == e).sum())
    rows.append(row)
EP = pd.DataFrame(rows); display(EP)
EP.to_csv("/content/drive/MyDrive/ZeroTrace/cic_backstop_episodes.csv", index=False)

# ---- step 5: benign hosts (every host except the attacker) -- real false alarms and gate cost
B = S[S.host != ATTACKER]
ben = {"host_windows": len(B), "host_hours": round(len(B) * 30 / 3600, 1), "hosts": B.host.nunique(),
       "rule_alarm_windows_always_on": int(B.scan.sum())}
for name in IDX:
    op = B["unmatched_" + name] >= Z.GATE_MIN
    ben[f"gate_open_share_{name[:4]}"] = round(op.mean(), 3)
    ben[f"alarm_windows_gated_{name[:4]}"] = int((op & B.scan).sum())
    ben[f"packet_share_read_{name[:4]}"] = round(B.pkts[op].sum() / B.pkts.sum(), 3)
display(pd.Series(ben).to_frame("benign (non-attacker hosts)"))
display(B[B.scan].groupby(["host", "family"]).size().sort_values(ascending=False).head(10).to_frame("alarm windows"))
pd.Series(ben).to_csv("/content/drive/MyDrive/ZeroTrace/cic_backstop_benign.csv")
print("ROWS:", len(EP))   # DONE CHECK: ROWS: 10 -> screenshot steps 1, 2, 4 and 5 and send them
