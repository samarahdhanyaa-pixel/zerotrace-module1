# ZeroTrace+ Module 1 — Lab testbed (reproducible)

Everything here was run on one Linux machine (Ubuntu 24.04, kernel 6.18) using **network namespaces**:
three isolated "computers" on one virtual switch (`br0`). No other network was touched.

| Host | IP | Role |
|---|---|---|
| att | 10.0.0.1 | runs Nmap 7.94SVN |
| vic | 10.0.0.2 | victim: OpenSSH 9.6 (22), FTP-like banner (21), Python HTTP (80, 8080), dnsmasq DNS (53), UDP responder (123) |
| cli | 10.0.0.3 | normal user: web, DNS, SSH/FTP banners, NTP-like UDP, ping, plus a few realistic mistakes (closed DB port 3306, closed syslog 514) |

Firewall states (victim, iptables): **FW_OFF** = no rules; **FW_ON** = drop everything except the open service ports (mirrors CIC-IDS2017's two phases).

## Campaign
5 techniques × 2 firewall states × 10 repeats = **100 labelled scan episodes** (`results/manifest.csv` = R001–R050, `results/manifest_b.csv` = R051–R100)
- SYN `-sS`, Connect `-sT`, Version `-sV` (top 1000 TCP ports); UDP `-sU -F` (top 100); IP-protocol `-sO` (256 protocols)
- `-Pn -n`; repeats 1–3 and 6–8 at `-T4`, 4–5 and 9–10 at `-T3`; 15 s of normal-only traffic before and after each scan
- plus 10 minutes of normal-only traffic (`BENIGN_ONLY.pcap`) and a 10-minute **busy** capture with four extra heavy clients cl4–cl7, 10.0.0.4–7 (`BUSY_ONLY.pcap`, ~88k packets) for false-alarm testing
- plus 18 **evasive / non-Nmap** runs V001–V018 (`results/manifest_evasive.csv`, FW_OFF, 3 each): slow `--scan-delay 1s` (100 ports), slow `--scan-delay 5s` (40 ports), fragmented `-sS -f`, decoys `-D RND:5`, masscan 1.3.2 (1000 ports, 500 pps), ZMap 2.1.1 horizontal sweep of port 80 over 10.0.0.0/24
- Ground truth is exact: every packet to/from 10.0.0.1 is scan traffic.

## Flow exporters (all default settings)
- **CICFlowMeter original**: github.com/ahlashkari/CICFlowMeter @ 98a5ebad (5 Jan 2022)
- **CICFlowMeter fixed** (Engelen et al., SPW 2021): github.com/GintsEngelen/CICFlowMeter @ 4dd5319a (26 Jun 2024)
- **NFStream** 6.6.0 (pip, default settings) — visibility audit only
- **Argus** 3.0.8.2 (`argus` + `ra -nn`) and **NetFlow v9** (softflowd 1.1.0 → nfcapd → nfdump 1.7.3 `-o raw`) via `extract_more.py` — visibility audit only
- Zeek could not be installed on the build server (download blocked), so it is not included
Both CICFlowMeter versions were compiled from source with a minimal command-line driver (`ZtCmd.java`) that reproduces the tool's own `Cmd.readPcapFile` logic (flow timeout 120 s, activity timeout 5 s); GUI and file-type-sniffing code were left out because the build server could not download Maven dependencies.

## Scripts (run in this order)
`testbed.sh up` → `campaign.sh` (+ `campaign2.sh` for repeats 6–10, busy capture and evasive runs; resumable) → `packets.py` → `extract_flows.sh` + `extract_nfstream.py` + `extract_more.py` → `visibility.py` → `evaluate.py` → `ambiguity.py` → `evasion.py` → `figures.py`

## Backstop rules (fixed before evaluation, not tuned)
30 s windows per host. Scan if ≥10 distinct TCP SYN targets, or ≥10 distinct UDP targets the host started, or ≥5 IP protocols to one host.
Family: ≥5 protocols → IPproto; ≥10 UDP → UDP; TCP: payload sent on ≥2 opened ports → Version; SYN-ACK answered by bare RST → SYN; SYN-ACK answered by ACK → Connect.
Visibility gate: opens when ≥10 packets involving the host in the window have **no exported flow** for their connection key (TCP/UDP 5-tuple; other protocols: protocol number + IP pair).
One definition fix was made during development (count a UDP packet as a knock only if its sender started the conversation — server replies are not probes). No thresholds were changed.

## Building the two CICFlowMeter versions
```
git clone https://github.com/ahlashkari/CICFlowMeter.git orig  && (cd orig  && git checkout 98a5ebad)
git clone https://github.com/GintsEngelen/CICFlowMeter.git fixed && (cd fixed && git checkout 4dd5319a)
```
Compile each version's `src/main/java/cic/cs/unb/ca/jnetpcap/*.java`, `jnetpcap/worker/FlowGenListener.java`, `Sys.java` and our `scripts/ZtCmd.java` (package `cic.cs.unb.ca.ifm`) with `javac`, against the bundled `jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar` plus commons-io, commons-lang3, commons-math3, slf4j and guava. In `Utils.java`, the Tika file-type check was replaced by a constant (Tika was not available offline). `extract_flows.sh` expects the builds in `/tmp/cfm/{orig,fixed}/build_*`.

Paths: scripts assume the lab lives in `/home/claude/lab`; change `LAB` in `common.py` and the paths in the shell scripts if yours differs.

## Ambiguity gate (upgrade, 7 Dec 2026)
`scripts/ambiguity.py`: packet analysis also opens when the flow model flags scan flows but its top-two family probabilities differ by < 0.3 (margin fixed before running). Results in `results/ambiguity_gate_*.csv`.

## Results at 100 episodes (7 Dec 2026)
| System | CICFlowMeter original | CICFlowMeter corrected | Host windows sent to packets |
|---|---|---|---|
| Flow model (majority vote) | 92/100 | 72/100 | 0% |
| + visibility gate | 93/100 | 72/100 | 45% / 21% |
| + ambiguity gate (margin 0.3) | **100/100** | **100/100** | 49% / 28% |
| Packet rules always on | 100/100 | 100/100 | 100% |

Benign: flow-model false alarms 3/247 and 2/189 flows (normal), 12/532 and 7/405 (busy); backstop alarms 0 on both captures. With the original exporter the visibility gate opens in 94/120 busy windows (ordinary single-packet flows are dropped too).

Evasive runs (`results/evasion_by_run.csv`): flow model alerts on 18/18 but names fragmented/decoy/masscan/ZMap correctly in 1/24 runs; packet rules name decoys, masscan and ZMap as SYN 3/3 each, detect the 1 s slow scan without a family, miss the 5 s slow scan (under 10 targets per 30 s) and miss fragmented scans (no IP reassembly in `packets.py`).

### Robustness check (`scripts/ambiguity_curve.py`)
Training and test runs from different recording sessions (train repeats 1, 1–2, 1–3, 1–5 → test 6–10; 6–10 → 1–5; LOO within 1–5): both gates score 48–50/50 in every split, **297/300 per exporter**, 0 non-attacker alarms. One training repeat already gives 50/50 on repeats 6–10, so accuracy is not driven by training size. All misses: Version FW_OFF runs R003, R013, R043 confidently labelled SYN (gates stayed shut).

### Trigger comparison + cost (`scripts/compare_gates.py`, session two-fold)
Identified (orig / corrected): flow only 88/79 · confidence trigger 97/88 · visibility 89/79 · visibility+ambiguity 98/98 · all three 100/100 · always-on 100/100. 40 / 19 attacker scan windows had NO attacker flow record (IP-protocol, FW_OFF): visibility gate opened in all, confidence trigger in none. Packets read during scans: 51–98%; on the busy capture only corrected+our gates stayed low (26%). Measured runtime in this Python prototype did not drop (≈0.03 s ML, 0.02 s lookup, 0.06 s full packet analysis per capture).

### Cross-exporter (`scripts/xexporter.py`)
Only protocol + fwd/bwd packet counts are shared by all 5 exporters; with these, busy-capture false alarms were 6–100% even on the training exporter, so 5-way transfer needs a feature mapping. CICFlowMeter orig↔corrected transfer (77 features) is in `eval_by_run.csv` (`xfer_*`).

### Sensitivity + seeds (`sensitivity.py`, `compare_seeds.py`)
Packet rules, threshold 10: window 15 s → 81/100; ≥30 s → 100/100; ≥60 s names the 1 s slow scan, ≥120 s names the 5 s slow scan; 0 benign alarms. Threshold 5 → 77–156 benign alarm windows. Fragmented scans missed at every setting (no reassembly). Not used to re-pick the main setting. Seeds 0–4: all three triggers 100/100 every seed; visibility+ambiguity 98/98; confidence trigger 88–98 (corrected), 96–98 (original). 729 benign host windows (~6.1 host-hours), 0 alarms → ≤0.5 alarm windows/host-hour (95%).
