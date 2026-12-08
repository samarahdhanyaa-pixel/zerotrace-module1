"""Module 2: one row of network-wide features per 10 s window of each episode pcap."""
import dpkt, socket, sys, os, numpy as np, pandas as pd
from collections import defaultdict
W = 10.0; ATT = "10.0.0.1"
def ipstr(b): return socket.inet_ntoa(b)

def window_rows(path):
    pk = []
    with open(path, "rb") as f:
        for ts, buf in dpkt.pcap.Reader(f):
            try: e = dpkt.ethernet.Ethernet(buf)
            except Exception: continue
            if not isinstance(e.data, dpkt.ip.IP): continue
            p = e.data; t = p.data; r = [ts, ipstr(p.src), ipstr(p.dst), p.p, -1, -1, 0, 0, len(buf), -1, -1]
            if p.p == 6 and isinstance(t, dpkt.tcp.TCP): r[4:8] = [t.sport, t.dport, t.flags, len(t.data)]; r[9] = t.seq
            elif p.p == 17 and isinstance(t, dpkt.udp.UDP): r[4:8] = [t.sport, t.dport, 0, len(t.data)]
            elif p.p == 1 and isinstance(t, dpkt.icmp.ICMP): r[10] = t.type * 100 + t.code
            pk.append(r)
    d = pd.DataFrame(pk, columns=["ts", "src", "dst", "proto", "sport", "dport", "fl", "plen", "flen", "seq", "icmp"])
    t0 = d.ts.min(); d["win"] = ((d.ts - t0) // W).astype(int)
    d = d.sort_values("ts")
    # who started each conversation (first packet sender)
    a, b = d.src.values, d.dst.values
    lo = np.where(a < b, a, b); hi = np.where(a < b, b, a)
    lp = np.where(a < b, d.sport.values, d.dport.values); hp = np.where(a < b, d.dport.values, d.sport.values)
    d["conv"] = [f"{x}|{y}|{z}|{u}|{v}" for x, y, z, u, v in zip(d.proto.values, lo, lp, hi, hp)]
    d["init"] = d.src.values == d.groupby("conv").src.transform("first").values
    rows = []
    for w, g in d.groupby("win"):
        tcp = g[g.proto == 6]; fl = tcp.fl.values
        syn = tcp[(fl & 0x02 > 0) & (fl & 0x10 == 0)]; sa = tcp[(fl & 0x12) == 0x12]
        rst = tcp[(fl & 0x04) > 0]
        icu = g[(g.proto == 1) & (g.icmp // 100 == 3)]
        # SYN -> SYN-ACK handshake time and unanswered SYNs
        first_syn = syn.groupby(["src", "dst", "sport", "dport"]).ts.min()
        first_sa = sa.groupby(["dst", "src", "dport", "sport"]).ts.min()
        first_sa.index.names = first_syn.index.names
        j = pd.concat([first_syn.rename("s"), first_sa.rename("a")], axis=1).dropna(subset=["s"])
        rtt = ((j.a - j.s) * 1000).dropna(); rtt = rtt[rtt >= 0]
        # retransmissions: same segment (conn + seq + payload length) seen again
        seg = tcp[(tcp.plen > 0) | ((tcp.fl & 0x02) > 0)]
        retx = int(seg.duplicated(subset=["src", "dst", "sport", "dport", "seq", "plen"]).sum())
        # knock spread per source: distinct targets of conversations it started (TCP SYN or UDP)
        kn = g[g.init & (((g.proto == 6) & (g.fl & 0x02 > 0) & (g.fl & 0x10 == 0)) | (g.proto == 17))]
        tg = kn.groupby("src").apply(lambda x: len(set(zip(x.dst, x.dport, x.proto))), include_groups=False) if len(kn) else pd.Series(dtype=float)
        dns_q = g[(g.proto == 17) & (g.dport == 53)]; dns_r = g[(g.proto == 17) & (g.sport == 53)]
        top = g.src.value_counts()
        rows.append(dict(win=int(w), t_start=t0 + w * W, pkts=len(g), bytes=int(g.flen.sum()), n_src=g.src.nunique(),
            conversations=g.conv.nunique(), syn=len(syn), synack=len(sa), handshake_ratio=len(sa) / max(len(syn), 1),
            unanswered_syn_ratio=float(j.a.isna().mean()) if len(j) else 0.0, rst=len(rst), rst_ratio=len(rst) / max(len(tcp), 1),
            icmp_unreach=len(icu), icmp_unreach_ratio=len(icu) / max(len(g), 1), retrans=retx, retrans_ratio=retx / max(len(seg), 1),
            rtt_median_ms=float(rtt.median()) if len(rtt) else 0.0, rtt_p90_ms=float(rtt.quantile(0.9)) if len(rtt) else 0.0,
            dns_queries=len(dns_q), dns_answer_ratio=len(dns_r) / max(len(dns_q), 1),
            max_targets_one_src=int(tg.max()) if len(tg) else 0, max_syn_one_src=int(syn.src.value_counts().max()) if len(syn) else 0,
            top_src_share=float(top.iloc[0] / len(g)), bytes_per_conv=float(g.flen.sum() / max(g.conv.nunique(), 1)),
            udp_pkts=int((g.proto == 17).sum()), icmp_pkts=int((g.proto == 1).sum()), attacker_pkts=int(((g.src == ATT) | (g.dst == ATT)).sum())))
    return pd.DataFrame(rows)

if __name__ == "__main__":
    os.makedirs("/home/claude/lab/m2/features", exist_ok=True)
    for p in sys.argv[1:]:
        out = "/home/claude/lab/m2/features/" + os.path.basename(p).replace(".pcap", ".csv")
        window_rows(p).to_csv(out, index=False); print(p, "ok")
