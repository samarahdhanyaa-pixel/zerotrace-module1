"""Visibility audit: how much of each scan's packet evidence survives into flow records?
A scan packet is 'covered' if the flow tool exported a flow for its connection key holding at least as many packets."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *

def audit(run, ver, pk=None):
    pk = packets(run) if pk is None else pk
    s = pk[(pk.src == ATT) | (pk.dst == ATT)].copy()
    s["key"] = pkt_key(s)
    fl = flows(run, ver); fs = fl[fl.is_scan].copy()
    fs["key"] = flow_key(fs)
    fpk = (fs["Total Fwd Packet"] + fs["Total Bwd packets"]).groupby(fs["key"]).sum()
    obs = s.groupby("key").size()
    cov = pd.concat([obs.rename("obs"), fpk.rename("flow")], axis=1).fillna(0)
    cov["covered"] = np.minimum(cov.obs, cov.flow)
    s["key_has_flow"] = s.key.isin(fpk.index)
    probes = s[s.src == ATT]; resp = s[s.src != ATT]
    icmp_err = resp[(resp.proto == 1) & (resp.icmp_type == 3)]
    # distinct targets knocked (port or protocol) and how many of them appear in some flow
    t = probes.copy()
    t["target"] = np.where(t.proto.isin([6, 17]), t.proto.astype(str) + "/" + t.dport.astype(str), "ipproto/" + t.proto.astype(str))
    tgt_total = t.target.nunique()
    # a knocked target is still identifiable from flows if a flow keeps its port (TCP/UDP) or its protocol number (others)
    fprotos = set(fs.Protocol.astype(int))
    ident = np.where(t.proto.isin([6, 17]), t.key_has_flow, t.proto.isin(fprotos))
    tgt_seen = t[ident].target.nunique()
    return dict(run=run, extractor=ver, scan_packets=len(s), probe_packets=len(probes), response_packets=len(resp),
                icmp_errors=len(icmp_err), scan_flow_records=int(len(fs)),
                packet_coverage=round(cov.covered.sum() / max(1, cov.obs.sum()), 3),
                probe_pkts_with_flow=round(probes.key_has_flow.mean() if len(probes) else np.nan, 3),
                icmp_errors_with_flow=round(icmp_err.key_has_flow.mean(), 3) if len(icmp_err) else np.nan,
                targets_knocked=tgt_total, targets_in_flows=tgt_seen)

if __name__ == "__main__":
    m = manifest(); rows = []
    for r in m.itertuples():
        pk = packets(r.run_id)
        for ver in ("orig", "fixed", "nfstream", "argus", "netflow"):
            d = audit(r.run_id, ver, pk); d.update(technique=r.technique, fw=r.fw, timing=r.timing); rows.append(d)
    A = pd.DataFrame(rows); A.to_csv("/home/claude/lab/results/visibility_by_run.csv", index=False)
    S = A.groupby(["technique", "fw", "extractor"]).agg(runs=("run", "count"), probe_pkts=("probe_packets", "median"),
            responses=("response_packets", "median"), icmp_err=("icmp_errors", "median"), flow_records=("scan_flow_records", "median"),
            min_flow_records=("scan_flow_records", "min"), max_flow_records=("scan_flow_records", "max"),
            pkt_coverage=("packet_coverage", "median"), targets=("targets_knocked", "median"), targets_in_flows=("targets_in_flows", "median")).reset_index()
    S.to_csv("/home/claude/lab/results/visibility_summary.csv", index=False)
    pd.set_option("display.width", 250); print(S.to_string(index=False))
