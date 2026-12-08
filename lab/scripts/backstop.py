"""Packet-window knock-response features + the visibility gate.
Thresholds were fixed BEFORE looking at results (from TCP/UDP/ICMP semantics), not tuned:
  scan if >=10 distinct TCP SYN targets, or >=10 distinct UDP targets, or >=5 distinct IP protocols to one host, in a 30 s window."""
import sys; sys.path.insert(0, "/home/claude/lab/scripts")
from common import *
W = 30; T_TCP = 10; T_UDP = 10; T_PROTO = 5; GATE_MIN_UNMATCHED = 10

def window_features(pk, t0):
    pk = pk.copy(); pk["win"] = ((pk.ts - t0) // W).astype(int)
    # a UDP packet only counts as a 'knock' if its sender started that conversation
    # (server replies to many client ports are not probes) -- definition fix made once during development
    pk = pk.sort_values("ts"); k = pkt_key(pk); pk["ckey"] = k
    first_sender = pk.groupby("ckey").src.first()
    pk["initiator"] = pk.src.values == first_sender.reindex(pk.ckey).values
    out = []
    for (h, w), g in pk.groupby(["src", "win"]):            # h = host whose behaviour we describe
        inn = pk[(pk.dst == h) & (pk.win == w)]
        syn = g[(g.proto == 6) & (g["flags"] == "S")]
        udp = g[(g.proto == 17) & g.initiator]
        proto_max = g.groupby("dst").proto.nunique().max()
        sa_in = inn[(inn.proto == 6) & (inn["flags"] == "SA")]
        opened = set(zip(sa_in.src, sa_in.sport))
        tcp_out = g[g.proto == 6]
        half = {(d, p) for d, p, f in zip(tcp_out.dst, tcp_out.dport, tcp_out["flags"]) if f == "R" and (d, p) in opened}
        full = {(d, p) for d, p, f in zip(tcp_out.dst, tcp_out.dport, tcp_out["flags"]) if f == "A" and (d, p) in opened}
        pay = {(d, p) for d, p, n in zip(tcp_out.dst, tcp_out.dport, tcp_out.plen) if n > 0}
        out.append(dict(host=h, win=w, pkts_out=len(g), syn_targets=len(set(zip(syn.dst, syn.dport))),
                        udp_targets=len(set(zip(udp.dst, udp.dport))), proto_max=int(proto_max),
                        synack_in=len(sa_in), rst_in=int(((inn.proto == 6) & inn["flags"].str.contains("R")).sum()),
                        icmp_port_unreach_in=int(((inn.proto == 1) & (inn.icmp_type == 3) & (inn.icmp_code == 3)).sum()),
                        icmp_proto_unreach_in=int(((inn.proto == 1) & (inn.icmp_type == 3) & (inn.icmp_code == 2)).sum()),
                        half_open=len(half), full_open=len(full - half), payload_conns=len(pay)))
    return pd.DataFrame(out)

def classify(f):
    """Knock-response rules -> (is_scan, family)."""
    if f.proto_max >= T_PROTO: return True, "IPproto"
    if f.udp_targets >= T_UDP: return True, "UDP"
    if f.syn_targets >= T_TCP:
        if f.payload_conns >= 2: return True, "Version"
        if f.half_open >= 1 and f.full_open == 0: return True, "SYN"
        if f.full_open >= 1: return True, "Connect"
        return True, "TCP-scan (no open port seen)"
    return False, None

def gate_counts(pk, fl, t0):
    """Visibility gate input: per (host, window), packets involving the host whose connection has NO exported flow."""
    pk = pk.copy(); pk["win"] = ((pk.ts - t0) // W).astype(int); pk["key"] = pkt_key(pk)
    have = set(flow_key(fl)) if len(fl) else set()
    pk["unmatched"] = ~pk.key.isin(have)
    a = pk.groupby(["src", "win"]).unmatched.sum(); b = pk.groupby(["dst", "win"]).unmatched.sum()
    a.index.names = b.index.names = ["host", "win"]
    return a.add(b, fill_value=0).rename("unmatched").reset_index()

def run_backstop(pk, fl, t0, gated=True):
    F = window_features(pk, t0)
    if len(F) == 0: return F
    G = gate_counts(pk, fl, t0)
    F = F.merge(G, on=["host", "win"], how="left").fillna({"unmatched": 0})
    F["gate_open"] = F.unmatched >= GATE_MIN_UNMATCHED
    res = F.apply(classify, axis=1, result_type="expand"); F["bs_scan"] = res[0]; F["bs_family"] = res[1]
    if gated:
        F.loc[~F.gate_open, ["bs_scan"]] = False
    return F
