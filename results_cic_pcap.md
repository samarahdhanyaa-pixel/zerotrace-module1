# CIC-IDS2017 Friday pcap: visibility gate + packet rules (8 Dec 2026, notebook cell E)
Friday-WorkingHours.pcap (8.84 GB, pcapng, HF mirror bencorn/CICIDS2017); processed 16:25–18:40 UTC, 2,026,088 packets, 36,505 host-windows.

| Ep | Tech | FW | records orig/corr | gate windows orig/corr | named | pcap probes |
|---|---|---|---|---|---|---|
| E1/E3/E5 | SYN/Connect/Version | on | 104–161 | 0/0 | – | only 5 TCP ports reach victim (21,22,80,443,444) |
| E9 | UDP | on | 0/1 | 4/2 | – | 39 pkts, UDP ports 21,22 only |
| E2 | SYN | off | 58,778/58,672 | 4/4 | SYN | 997 ports |
| E4 | Connect | off | 80,437/80,523 | 4/4 | Connect | 998 ports |
| E6/E7 | Version | off | 11,150/11,076; 9,121/9,060 | 1/2; 1/1 | Version | 999 ports |
| E8 | IPproto | off | 1/33 | 4/4 | – | 183 pkts, protocols ICMP 30, IGMP 60, UDP 33, SCTP 60 (4 < threshold 5) |
| E10 | UDP | off | 1/2 | 3/3 | UDP | 196 pkts, 82 UDP ports |

Benign (non-attacker hosts): 36,452 host-windows, 4,371 hosts, 303.8 host-hours. Rules always on: 264 alarm windows (all "Version" on 10 internal clients). Behind gate: original 25 alarm windows (gate open 4.7%, packets read 15.8%); corrected 0 (gate open 0.1%, packets read 8.0%).
