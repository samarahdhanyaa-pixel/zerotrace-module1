#!/bin/bash
# convert any finished capture that hasn't been processed yet (skips the one being written)
cd /home/claude/lab
cur=$(ls -t pcaps/*.pcap | head -1)
for p in pcaps/*.pcap; do
  b=$(basename $p .pcap); [ "$p" = "$cur" ] && ! grep -q "CAMPAIGN2_DONE" logs/campaign2.log && continue
  [ -f flows/netflow/$b.csv ] && continue
  python3 scripts/packets.py $p >/dev/null 2>&1
  PCAPS=$PWD/$p bash scripts/extract_flows.sh >/dev/null 2>&1
  python3 scripts/extract_nfstream.py $p >/dev/null 2>&1
  timeout 120 python3 scripts/extract_more.py $p >/dev/null 2>&1
  echo "processed $b"
done
