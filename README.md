# ZeroTrace+ Module 1: When flow records lose the scan

Code, labels and results for the paper **"When Flow Records Lose the Scan: A Packet-Verified Visibility Audit of Nmap Technique Detection and a Visibility-Gated Packet Fallback"** (Dhanyaasri M, Amrita Vishwa Vidyapeetham, Chennai).

Flow-based ML intrusion detectors can only judge what a flow exporter writes down. This repository separates **visibility failures** (the evidence never reaches a flow record) from **classification failures** (it does, but is misread), for five Nmap techniques: SYN, Connect, Version, UDP and IP-protocol.

1. **CIC-IDS2017** (original vs. corrected release): per-technique leave-one-episode-out evaluation with an overlap audit, confidence intervals, cross-release transfer, a rule baseline and SHAP.
2. **Controlled lab** (Linux network namespaces): 100 labelled Nmap episodes plus 18 evasive/non-Nmap runs (slow, fragmented, decoys, masscan, ZMap) and two benign captures, converted by **five exporters** (CICFlowMeter original and corrected, NFStream, Argus, NetFlow v9).
3. **Visibility-gated packet fallback**: a visibility gate (packets with no matching flow record) and an ambiguity gate (close family probabilities) open 30 s host windows for packet-level knock–response rules. They are compared head-to-head with a detection-confidence trigger and run on the **real CIC-IDS2017 Friday pcap**.

> ⚠️ Scanning code is for **isolated lab use only**. Everything here runs inside network namespaces on one machine. Never scan networks or devices you do not own or have permission to test.

## Key results
| Finding | Number |
|---|---|
| Original CICFlowMeter, firewall on: knocked TCP ports still identifiable | 0–2% (NFStream, Argus, NetFlow v9: 93–100%) |
| CIC-IDS2017 unseen-episode Connect recall (RF), original vs corrected | 0.828 (95% CI 0.803–0.849) vs 0.999 (0.993–1.000) |
| Models moved between releases | recall collapses to 0.00–0.01 on SYN |
| Lab, separate train/test sessions: technique named | visibility+ambiguity gates 98/100 vs confidence trigger 88/100 (McNemar p = 0.013); all three triggers 100/100 for 5 seeds |
| CIC pcap, UDP episode E10 (only 1–2 flow records) | gate opened, packet rules named it **UDP** |
| CIC pcap benign traffic (≈304 host-hours) | packet rules always on: 264 false-alarm windows; behind the gate (corrected release): **0**, reading 8% of packets |

Honest limits: slow (5 s) and fragmented scans are missed at the 30 s window; probes dropped by an upstream firewall are invisible to any internal sensor; all lab work uses one machine and one victim.

## Repository layout
| Path | What it is |
|---|---|
| `data/cic_ids2017_scan_episodes.csv` | The 10 packet-verified CIC-IDS2017 scan episodes (UTC windows, technique, firewall state, flow counts per release) |
| `notebook/ZeroTrace_Module1_ScanTechniques.ipynb` | Google Colab notebook for all CIC-IDS2017 experiments, including the pcap run (last cells) |
| `lab/` | Testbed, scan campaigns, flow extraction (5 exporters), visibility audit, gates, evaluation scripts and result CSVs (see `lab/README.md`) |
| `lab/scripts/zt_cic.py` | Streaming visibility gate + knock–response rules for real pcap/pcapng files |
| `results_cic_pcap.md` | Per-episode and benign results on the CIC-IDS2017 Friday pcap |
| `figures/` | Paper figures |

## Data you must download yourself
- **Original CIC-IDS2017** `GeneratedLabelledFlows` → `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (Canadian Institute for Cybersecurity).
- **Corrected CIC-IDS2017** (Engelen et al.) → `friday.csv` from the Distrinet improved-dataset page.
- **Friday pcap** (8.84 GB): downloaded automatically by the notebook from the Hugging Face mirror `bencorn/CICIDS2017`.

Put the two CSVs in `MyDrive/ZeroTrace/data/` and run the notebook top to bottom (Runtime → Run all).

## Ground truth
Episode windows come from Á. Molinero Pañeda, *Evaluación de técnicas de detección de intrusiones*, Bachelor's thesis, Universidad de Oviedo, 2025, Sec. 7.4, pp. 114–115 (https://hdl.handle.net/10651/80177).

## Reproducing the lab
Requires root on Linux (Ubuntu 24.04 tested) with `nmap masscan zmap tcpdump tshark iptables argus-server argus-client softflowd nfdump openssh-server dnsmasq-base`, Java, and Python packages `dpkt pandas scikit-learn nfstream matplotlib pyarrow scipy`. The full pipeline order is in `lab/README.md`.

## License
MIT (see `LICENSE`).
