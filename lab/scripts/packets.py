"""Turn each pcap into a per-packet table (one row per IPv4 packet).
For ICMP error messages we also record the protocol/ports of the packet they quote,
so a 'knock' and its 'response' can be linked."""
import dpkt, socket, sys, os, pandas as pd

def ip(b): return socket.inet_ntoa(b)

def parse(pcap_path):
    rows = []
    with open(pcap_path, "rb") as f:
        for ts, buf in dpkt.pcap.Reader(f):
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except Exception:
                continue
            if not isinstance(eth.data, dpkt.ip.IP):
                continue
            p = eth.data
            r = dict(ts=ts, src=ip(p.src), dst=ip(p.dst), proto=p.p, sport=-1, dport=-1, flags="",
                     plen=0, icmp_type=-1, icmp_code=-1, q_proto=-1, q_sport=-1, q_dport=-1, frame_len=len(buf))
            t = p.data
            if p.p == 6 and isinstance(t, dpkt.tcp.TCP):
                r.update(sport=t.sport, dport=t.dport, plen=len(t.data))
                fl = t.flags
                r["flags"] = "".join(c for c, m in [("F", 1), ("S", 2), ("R", 4), ("P", 8), ("A", 16), ("U", 32)] if fl & m)
            elif p.p == 17 and isinstance(t, dpkt.udp.UDP):
                r.update(sport=t.sport, dport=t.dport, plen=len(t.data))
            elif p.p == 1 and isinstance(t, dpkt.icmp.ICMP):
                r.update(icmp_type=t.type, icmp_code=t.code)
                if t.type == 3:                       # destination unreachable: quotes the original packet
                    try:
                        q = dpkt.ip.IP(bytes(t.data)[4:])
                        r["q_proto"] = q.p
                        if q.p in (6, 17):
                            qb = bytes(q.data)
                            r["q_sport"] = int.from_bytes(qb[0:2], "big"); r["q_dport"] = int.from_bytes(qb[2:4], "big")
                    except Exception:
                        pass
            rows.append(r)
    return pd.DataFrame(rows)

if __name__ == "__main__":
    for path in sys.argv[1:]:
        out = "/home/claude/lab/packets/" + os.path.basename(path).replace(".pcap", ".parquet")
        df = parse(path); df.to_parquet(out, index=False)
        print(path, len(df))
