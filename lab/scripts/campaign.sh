#!/bin/bash
# Runs the labelled scan campaign. One pcap per run, captured on the bridge (sees all 3 hosts).
cd /home/claude/lab
MAN=results/manifest.csv
echo "run_id,technique,fw,timing,nmap_args,scan_start,scan_end,pcap" > $MAN
declare -A ARGS=( [SYN]="-sS" [Connect]="-sT" [Version]="-sV" [UDP]="-sU -F" [IPproto]="-sO" )
PAD=15; R=0
for rep in 1 2 3 4 5; do
  if [ $rep -le 3 ]; then T=T4; else T=T3; fi
  for fw in fw_off fw_on; do
    bash scripts/testbed.sh $fw
    for tech in SYN Connect Version UDP IPproto; do
      R=$((R+1)); id=$(printf "R%03d" $R); p=pcaps/$id.pcap
      tcpdump -i br0 -U -n -w $p >/dev/null 2>&1 & TD=$!
      sleep $PAD
      s=$(date +%s.%N)
      ip netns exec att nmap -Pn -n -$T ${ARGS[$tech]} 10.0.0.2 -oN logs/$id.nmap >/dev/null 2>&1
      e=$(date +%s.%N)
      sleep $PAD
      kill $TD; wait $TD 2>/dev/null
      echo "$id,$tech,${fw^^},$T,\"-Pn -n -$T ${ARGS[$tech]}\",$s,$e,$p" >> $MAN
      echo "$(date +%T) $id $tech $fw $T $(echo "$e - $s" | bc)s"
    done
  done
done
bash scripts/testbed.sh fw_off
# 10 minutes of benign-only traffic for false-alarm testing
tcpdump -i br0 -U -n -w pcaps/BENIGN_ONLY.pcap >/dev/null 2>&1 & TD=$!
sleep 600; kill $TD
echo CAMPAIGN_DONE
