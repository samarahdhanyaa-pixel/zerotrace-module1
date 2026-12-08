"""Third, modern exporter (NFStream, default settings) -> same column names as CICFlowMeter for the visibility audit."""
import nfstream, pandas as pd, glob, os
os.makedirs("/home/claude/lab/flows/nfstream", exist_ok=True)
import sys
for p in (sys.argv[1:] or sorted(glob.glob("/home/claude/lab/pcaps/*.pcap"))):
    df = nfstream.NFStreamer(source=p).to_pandas()
    out = pd.DataFrame({"Flow ID": df.id.astype(str), "Src IP": df.src_ip, "Src Port": df.src_port, "Dst IP": df.dst_ip,
                        "Dst Port": df.dst_port, "Protocol": df.protocol, "Timestamp": df.bidirectional_first_seen_ms,
                        "Total Fwd Packet": df.src2dst_packets, "Total Bwd packets": df.dst2src_packets, "Label": "NA"})
    out.to_csv(f"/home/claude/lab/flows/nfstream/{os.path.basename(p)[:-5]}.csv", index=False)
    print(os.path.basename(p), len(out))
