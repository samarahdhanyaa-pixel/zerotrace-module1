"""Two more exporters for the visibility audit, both with default settings:
   Argus (argus + ra; the engine behind HERA) and NetFlow v9 (softflowd -> nfcapd -> nfdump)."""
import subprocess, os, sys, glob, socket, shutil, time, io, pandas as pd
OUT = "/home/claude/lab/flows"
def pnum(x):
    x = str(x).strip()
    if x.isdigit(): return int(x)
    try: return socket.getprotobyname(x.lower())
    except OSError: return -1
def port(x):
    x = str(x).strip()
    try: return int(x, 0)
    except ValueError: return 0
def std(df, src, sport, dst, dport, proto, fwd, bwd):
    return pd.DataFrame({"Flow ID": range(len(df)), "Src IP": df[src], "Src Port": df[sport].map(port), "Dst IP": df[dst],
                         "Dst Port": df[dport].map(port), "Protocol": df[proto].map(pnum), "Timestamp": 0,
                         "Total Fwd Packet": pd.to_numeric(df[fwd], errors="coerce").fillna(0),
                         "Total Bwd packets": pd.to_numeric(df[bwd], errors="coerce").fillna(0) if bwd else 0, "Label": "NA"})
def argus(p, name):
    a = f"/tmp/ex/{name}.argus"; subprocess.run(["argus", "-r", p, "-w", a], capture_output=True, timeout=300)
    txt = subprocess.run(["ra", "-r", a, "-nn", "-c", ",", "-s", "saddr", "sport", "daddr", "dport", "proto", "spkts", "dpkts"],
                         capture_output=True, text=True, timeout=300).stdout
    d = pd.read_csv(io.StringIO(txt)); d = d[d.Proto != "man"]
    os.remove(a); return std(d, "SrcAddr", "Sport", "DstAddr", "Dport", "Proto", "SrcPkts", "DstPkts")
def netflow(p, name, portno):
    dd = f"/tmp/ex/nf_{name}"; shutil.rmtree(dd, ignore_errors=True); os.makedirs(dd)
    nf = subprocess.Popen(["nfcapd", "-w", dd, "-p", str(portno)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
    subprocess.run(["softflowd", "-r", p, "-n", f"127.0.0.1:{portno}", "-v", "9"], capture_output=True, timeout=300)
    time.sleep(2); nf.terminate(); nf.wait(timeout=30)
    txt = subprocess.run(["nfdump", "-R", dd, "-o", "raw", "-q"], capture_output=True, text=True, timeout=300).stdout
    recs, cur = [], {}
    for line in txt.splitlines():
        if line.startswith("Flow Record"):
            if cur: recs.append(cur)
            cur = {}
        elif "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            if k in ("proto", "src port", "dst port", "in packets", "src addr", "dst addr"): cur[k] = v.split()[0]
    if cur: recs.append(cur)
    d = pd.DataFrame(recs, columns=["src addr", "src port", "dst addr", "dst port", "proto", "in packets"])
    shutil.rmtree(dd, ignore_errors=True)
    return std(d, "src addr", "src port", "dst addr", "dst port", "proto", "in packets", None)
if __name__ == "__main__":
    os.makedirs("/tmp/ex", exist_ok=True)
    for i, p in enumerate(sys.argv[1:]):
        name = os.path.basename(p)[:-5]; t = time.time()
        for ver, fn in (("argus", lambda: argus(p, name)), ("netflow", lambda: netflow(p, name, 9100 + i % 50))):
            os.makedirs(f"{OUT}/{ver}", exist_ok=True); fn().to_csv(f"{OUT}/{ver}/{name}.csv", index=False)
        print(name, round(time.time() - t, 1), "s", flush=True)
