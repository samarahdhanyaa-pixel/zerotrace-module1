import pandas as pd, numpy as np, glob, os
LAB = "/home/claude/lab"; ATT, VIC, CLI = "10.0.0.1", "10.0.0.2", "10.0.0.3"
FAMS = ["SYN", "Connect", "Version", "UDP", "IPproto"]

def manifest():
    """all standard runs: campaign 1 (R001-R050) + campaign 2 (R051-R100) when present"""
    parts = [pd.read_csv(f"{LAB}/results/manifest.csv")]
    if os.path.exists(f"{LAB}/results/manifest_b.csv"): parts.append(pd.read_csv(f"{LAB}/results/manifest_b.csv"))
    m = pd.concat(parts, ignore_index=True)
    m["rep"] = (m.run_id.str[1:].astype(int) - 1) // 10 + 1
    return m

def packets(run):
    return pd.read_parquet(f"{LAB}/packets/{run}.parquet")

def flows(run, ver):
    f = f"{LAB}/flows/{ver}/{run}.csv"
    d = pd.read_csv(f, low_memory=False)
    d = d[d["Flow ID"] != "Flow ID"].copy()
    for c in d.columns:
        if c not in ("Flow ID", "Src IP", "Dst IP", "Timestamp", "Label"):
            d[c] = pd.to_numeric(d[c], errors="coerce")
    d["Protocol"] = d["Protocol"].astype(int)
    d["is_scan"] = (d["Src IP"] == ATT) | (d["Dst IP"] == ATT)
    d["is_benign"] = ((d["Src IP"] == CLI) | (d["Dst IP"] == CLI)) & ~d["is_scan"]
    return d

def pkt_key(df):
    """Bidirectional key: TCP/UDP by 5-tuple; every other IP protocol by protocol number + IP pair
    (so a flow that erases the protocol number does not count as representing that knock)."""
    a = df.src.values; b = df.dst.values
    lo = np.where(a < b, a, b); hi = np.where(a < b, b, a)
    sp, dp = df.sport.values, df.dport.values
    lop = np.where(a < b, sp, dp); hip = np.where(a < b, dp, sp)
    tu = np.isin(df.proto.values, [6, 17])
    return np.where(tu, [f"{p}|{x}:{xp}|{y}:{yp}" for p, x, xp, y, yp in zip(df.proto.values, lo, lop, hi, hip)],
                    [f"o{p}|{x}|{y}" for p, x, y in zip(df.proto.values, lo, hi)])

def flow_key(fl):
    a = fl["Src IP"].values; b = fl["Dst IP"].values
    sp = fl["Src Port"].values.astype(int); dp = fl["Dst Port"].values.astype(int)
    lo = np.where(a < b, a, b); hi = np.where(a < b, b, a)
    lop = np.where(a < b, sp, dp); hip = np.where(a < b, dp, sp)
    tu = np.isin(fl.Protocol.values, [6, 17])
    return np.where(tu, [f"{p}|{x}:{xp}|{y}:{yp}" for p, x, xp, y, yp in zip(fl.Protocol.values, lo, lop, hi, hip)],
                    [f"o{p}|{x}|{y}" for p, x, y in zip(fl.Protocol.values, lo, hi)])
