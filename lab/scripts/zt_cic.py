"""ZeroTrace -- run the visibility gate + knock-response rules on a real pcap (CIC-IDS2017 Friday), streaming.

Same rules and thresholds as the lab (backstop.py), fixed before this run:
  30 s windows per host; scan if >=10 TCP SYN targets, >=10 UDP targets (conversations the host started)
  or >=5 IP protocols to one destination; visibility gate opens at >=10 packets with no matching flow record.
Packets are processed window by window, so an 8 GB pcap never has to fit in memory.
"""
import socket, bisect, numpy as np, pandas as pd

W, T_TCP, T_UDP, T_PROTO, GATE_MIN = 30, 10, 10, 5, 10
FLAG_BITS = [("F", 1), ("S", 2), ("R", 4), ("P", 8), ("A", 16), ("U", 32)]

def _ip(b): return socket.inet_ntoa(b)

def _lab_order_key(proto, src, sport, dst, dport):
    # identical ordering to common.pkt_key (address order only), so lab and CIC keys agree
    if src < dst: lo, lop, hi, hip = src, sport, dst, dport
    else: lo, lop, hi, hip = dst, dport, src, sport
    return f"{proto}|{lo}:{lop}|{hi}:{hip}" if proto in (6, 17) else f"o{proto}|{lo}|{hi}"

def _records(f):
    """streaming reader for classic pcap AND pcapng (CIC-IDS2017 mirrors use both); yields (ts, frame bytes, linktype)"""
    import struct
    head = f.read(24)
    magic = head[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        div = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        linktype = struct.unpack(end + "I", head[20:24])[0]; hdr = struct.Struct(end + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16: return
            sec, frac, incl, _ = hdr.unpack(h)
            yield sec + frac / div, f.read(incl), linktype
    elif magic == b"\x0a\x0d\x0d\x0a":                          # pcapng
        f.seek(0); end = "<"; ifaces = []
        while True:
            bh = f.read(8)
            if len(bh) < 8: return
            btype_raw, blen_raw = bh[:4], bh[4:8]
            if btype_raw == b"\x0a\x0d\x0d\x0a":                # section header: learn byte order
                bom = f.read(4); end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                blen = struct.unpack(end + "I", blen_raw)[0]; f.read(blen - 12); ifaces = []; continue
            btype, blen = struct.unpack(end + "II", bh)
            body = f.read(blen - 8)
            if btype == 1:                                           # interface description: linktype + time resolution
                lt = struct.unpack(end + "H", body[0:2])[0]; res = 1e-6; o = 8
                while o + 4 <= len(body) - 4:
                    code, ln = struct.unpack(end + "HH", body[o:o + 4])
                    if code == 0: break
                    if code == 9:
                        v = body[o + 4]; res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                    o += 4 + ((ln + 3) // 4) * 4
                ifaces.append((lt, res))
            elif btype == 6:                                         # enhanced packet
                iid, th, tl, cap = struct.unpack(end + "IIII", body[0:16])
                lt, res = ifaces[iid] if iid < len(ifaces) else (1, 1e-6)
                units = (th << 32) | tl; den = round(1 / res)
                if abs(den * res - 1) < 1e-12:                     # decimal resolution: same arithmetic as classic pcap
                    sec, frac = divmod(units, den); ts = sec + frac / den
                else: ts = units * res
                yield ts, body[20:20 + cap], lt
            elif btype == 3:                                         # simple packet (no timestamp) -- skip
                continue
    elif magic[:2] == b"\x1f\x8b":                                # gzip-compressed capture
        import gzip
        f.seek(0); yield from _records(gzip.GzipFile(fileobj=f))
    else:
        raise ValueError(f"unknown capture format (first bytes {head[:8].hex()}) -- send Claude a screenshot")

def packets(pcap_path, t_from=None, t_to=None):
    """yield one dict per IPv4 packet (same fields as the lab parser); hand-parsed headers for speed"""
    import struct
    u16 = struct.Struct(">H").unpack_from
    with open(pcap_path, "rb", buffering=1 << 22) as f:
        for ts, buf, lt in _records(f):
            if t_from is not None and ts < t_from: continue
            if t_to is not None and ts >= t_to: continue
            if lt == 1:                                   # Ethernet
                if len(buf) < 34: continue
                et = u16(buf, 12)[0]; off = 14
                while et in (0x8100, 0x88A8) and len(buf) >= off + 4:   # VLAN tags
                    et = u16(buf, off + 2)[0]; off += 4
                if et != 0x0800: continue
            elif lt == 101: off = 0                       # raw IP
            else: continue
            if len(buf) < off + 20 or (buf[off] >> 4) != 4: continue
            ihl = (buf[off] & 15) * 4; proto = buf[off + 9]
            src = socket.inet_ntoa(buf[off + 12:off + 16]); dst = socket.inet_ntoa(buf[off + 16:off + 20])
            tot = u16(buf, off + 2)[0]; frag = u16(buf, off + 6)[0] & 0x1FFF
            l4 = off + ihl; sport = dport = icmp_type = icmp_code = -1; flags = ""; plen = 0
            if frag == 0:                                 # only the first fragment carries the L4 header
                if proto == 6 and len(buf) >= l4 + 14:
                    sport, dport = u16(buf, l4)[0], u16(buf, l4 + 2)[0]
                    doff = (buf[l4 + 12] >> 4) * 4; fl = buf[l4 + 13]
                    flags = "".join(c for c, m in FLAG_BITS if fl & m); plen = max(0, tot - ihl - doff)
                elif proto == 17 and len(buf) >= l4 + 8:
                    sport, dport = u16(buf, l4)[0], u16(buf, l4 + 2)[0]; plen = max(0, u16(buf, l4 + 4)[0] - 8)
                elif proto == 1 and len(buf) >= l4 + 2:
                    icmp_type, icmp_code = buf[l4], buf[l4 + 1]
            yield dict(ts=ts, src=src, dst=dst, proto=proto, sport=sport, dport=dport, flags=flags, plen=plen,
                       icmp_type=icmp_type, icmp_code=icmp_code)

class FlowIndex:
    """flow records of one release: key -> sorted list of (start, end) times in UTC epoch seconds"""
    def __init__(self, src, sport, dst, dport, proto, start, dur_s, tol=120.0):
        self.d = {}
        for a, ap, b, bp, pr, s, du in zip(src, sport, dst, dport, proto, start, dur_s):
            if s != s: continue
            k = _lab_order_key(int(pr), a, int(ap), b, int(bp))
            self.d.setdefault(k, []).append((s - tol, s + max(du, 0) + tol))
        for v in self.d.values(): v.sort()
        self.starts = {k: [x[0] for x in v] for k, v in self.d.items()}
    def has(self, key, t):
        v = self.d.get(key)
        if not v: return False
        i = bisect.bisect_right(self.starts[key], t)
        return any(lo <= t <= hi for lo, hi in v[max(0, i - 50):i])

def window_features(df):
    """per host in one window -- same counters as lab backstop.window_features, vectorised per host"""
    out = []
    inn_by = dict(tuple(df.groupby("dst")))
    for h, g in df.groupby("src"):
        inn = inn_by.get(h, df.iloc[0:0])
        syn = g[(g.proto == 6) & (g["flags"] == "S")]
        udp = g[(g.proto == 17) & g.initiator]
        proto_max = g.groupby("dst").proto.nunique().max()
        sa_in = inn[(inn.proto == 6) & (inn["flags"] == "SA")]
        opened = set(zip(sa_in.src, sa_in.sport))
        tcp_out = g[g.proto == 6]
        half = {(d, p) for d, p, f in zip(tcp_out.dst, tcp_out.dport, tcp_out["flags"]) if f == "R" and (d, p) in opened}
        full = {(d, p) for d, p, f in zip(tcp_out.dst, tcp_out.dport, tcp_out["flags"]) if f == "A" and (d, p) in opened}
        pay = {(d, p) for d, p, n in zip(tcp_out.dst, tcp_out.dport, tcp_out.plen) if n > 0}
        out.append(dict(host=h, syn_targets=len(set(zip(syn.dst, syn.dport))), udp_targets=len(set(zip(udp.dst, udp.dport))),
                        proto_max=int(proto_max), half_open=len(half), full_open=len(full - half), payload_conns=len(pay)))
    return pd.DataFrame(out)

def classify(f):
    if f.proto_max >= T_PROTO: return True, "IPproto"
    if f.udp_targets >= T_UDP: return True, "UDP"
    if f.syn_targets >= T_TCP:
        if f.payload_conns >= 2: return True, "Version"
        if f.half_open >= 1 and f.full_open == 0: return True, "SYN"
        if f.full_open >= 1: return True, "Connect"
        return True, "TCP-scan (no open port seen)"
    return False, None

def run(pcap_path, t0, t_to, flow_indexes, progress_every=2_000_000):
    """Stream packets in [t0, t_to); return one row per (host, window) with rule verdict and, per release,
    the number of packets that have no matching flow record (visibility-gate input)."""
    first_sender, buf, rows, n = {}, {}, [], 0
    def flush(w):
        recs = buf.pop(w)
        df = pd.DataFrame(recs)
        F = window_features(df)
        if len(F) == 0: return
        res = F.apply(classify, axis=1, result_type="expand"); F["scan"] = res[0].astype(bool); F["family"] = res[1]
        F["win"] = w; F["t_start"] = t0 + w * W
        F["pkts"] = F.host.map(pd.concat([df.src, df.dst]).value_counts())
        for name in flow_indexes:
            um = df[~df["m_" + name]]
            c = pd.concat([um.src, um.dst]).value_counts()
            F["unmatched_" + name] = F.host.map(c).fillna(0).astype(int)
        rows.append(F)
    for r in packets(pcap_path, t0, t_to):
        n += 1
        if n % progress_every == 0: print(f"{n:,} packets ...", flush=True)
        k = _lab_order_key(r["proto"], r["src"], r["sport"], r["dst"], r["dport"])
        fs = first_sender.setdefault(k, r["src"]); r["initiator"] = (r["src"] == fs)
        for name, idx in flow_indexes.items():
            r["m_" + name] = idx.has(k, r["ts"])
        w = int((r["ts"] - t0) // W)
        buf.setdefault(w, []).append(r)
        for old in [x for x in buf if x < w - 2]: flush(old)      # tolerate slightly out-of-order packets
    for old in sorted(buf): flush(old)
    print(f"done: {n:,} packets")
    return pd.concat(rows, ignore_index=True) if rows else pd.DataFrame()
