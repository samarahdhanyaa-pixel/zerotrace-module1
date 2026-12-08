#!/bin/bash
# Upgrade campaign: (A) repeats 6-10 of the standard 50 cells, (B) 10 min busy-day benign capture,
# (C) evasive scans and other scanners (firewall off, 3 repeats each). Same testbed, same pcaps folder.
cd /home/claude/lab
# self-healing: rebuild the testbed (namespaces vanish if the sandbox restarts); resumable via the manifests
pkill -f "benign.py"; for ns in att vic cli cl4 cl5 cl6 cl7; do ip netns del $ns 2>/dev/null; done
bash scripts/testbed.sh down >/dev/null 2>&1; bash scripts/testbed.sh up
for i in 4 5 6 7; do ns=cl$i; ip netns add $ns; ip link add v_$ns type veth peer name eth0 netns $ns; ip link set v_$ns master br0; ip link set v_$ns up
  ip -n $ns addr add 10.0.0.$i/24 dev eth0; ip -n $ns link set eth0 up; ip -n $ns link set lo up; done
ip netns exec vic bash -c 'head -c 1000000 /dev/urandom > /tmp/big.bin'; sleep 2
done_run() { grep -q "^$1," results/manifest_b.csv results/manifest_evasive.csv 2>/dev/null; }
VMAC=$(ip netns exec vic cat /sys/class/net/eth0/address); printf "" > /tmp/empty_block.txt
pkill -f benign.py; ip netns exec cli nohup python3 scripts/benign.py > logs/benign2.log 2>&1 &
MB=results/manifest_b.csv; [ -f $MB ] || echo "run_id,technique,fw,timing,nmap_args,scan_start,scan_end,pcap" > $MB
declare -A ARGS=( [SYN]="-sS" [Connect]="-sT" [Version]="-sV" [UDP]="-sU -F" [IPproto]="-sO" )
PAD=15; R=50
for rep in 6 7 8 9 10; do
  if [ $rep -le 8 ]; then T=T4; else T=T3; fi
  for fw in fw_off fw_on; do
    bash scripts/testbed.sh $fw
    for tech in SYN Connect Version UDP IPproto; do
      R=$((R+1)); id=$(printf "R%03d" $R); p=pcaps/$id.pcap
      done_run $id && continue
      tcpdump -i br0 -U -n -w $p >/dev/null 2>&1 & TD=$!; sleep $PAD; s=$(date +%s.%N)
      ip netns exec att nmap -Pn -n -$T ${ARGS[$tech]} 10.0.0.2 -oN logs/$id.nmap >/dev/null 2>&1
      e=$(date +%s.%N); sleep $PAD; kill $TD; wait $TD 2>/dev/null
      echo "$id,$tech,${fw^^},$T,\"-Pn -n -$T ${ARGS[$tech]}\",$s,$e,$p" >> $MB; echo "$(date +%T) $id $tech $fw $T"
    done
  done
done
bash scripts/testbed.sh fw_off
# (B) busy day: the everyday user + 4 heavy users
if [ ! -f results/busy_done ]; then
for i in 4 5 6 7; do ip netns exec cl$i nohup python3 scripts/m2_benign.py 10.0.0.$i 3 $((i*7)) 1 >/dev/null 2>&1 & done
tcpdump -i br0 -U -n -w pcaps/BUSY_ONLY.pcap >/dev/null 2>&1 & TD=$!; sleep 600; kill $TD; pkill -f "m2_benign.py 10.0.0.[4567]"
echo "$(date +%T) BUSY_ONLY done"; touch results/busy_done; fi
# (C) evasive scans and other scanners
ME=results/manifest_evasive.csv; [ -f $ME ] || echo "run_id,variant,family,cmd,scan_start,scan_end,pcap" > $ME
declare -A EV=(
 [SLOW_1S]="nmap -Pn -n -sS -p 1-100 --scan-delay 1s --max-retries 1 10.0.0.2"
 [SLOW_5S]="nmap -Pn -n -sS -p 1-40 --scan-delay 5s --max-retries 1 10.0.0.2"
 [FRAGMENTED]="nmap -Pn -n -T4 -sS -f 10.0.0.2"
 [DECOYS]="nmap -Pn -n -T4 -sS -D RND:5 10.0.0.2"
 [MASSCAN]="masscan 10.0.0.2 -p1-1000 --rate 500 --router-mac $VMAC --adapter eth0 --adapter-ip 10.0.0.1 --wait 5"
 [ZMAP_HORIZONTAL]="zmap -p 80 -i eth0 -G $VMAC -b /tmp/empty_block.txt -r 300 -o /dev/null 10.0.0.0/24" )
V=0
for rep in 1 2 3; do
  for v in SLOW_1S SLOW_5S FRAGMENTED DECOYS MASSCAN ZMAP_HORIZONTAL; do
    V=$((V+1)); id=$(printf "V%03d" $V); p=pcaps/$id.pcap
    done_run $id && continue
    tcpdump -i br0 -U -n -w $p >/dev/null 2>&1 & TD=$!; sleep $PAD; s=$(date +%s.%N)
    timeout 400 ip netns exec att ${EV[$v]} >/dev/null 2>&1 < /dev/null
    e=$(date +%s.%N); sleep $PAD; kill $TD; wait $TD 2>/dev/null
    echo "$id,$v,SYN,\"${EV[$v]}\",$s,$e,$p" >> $ME; echo "$(date +%T) $id $v"
  done
done
echo CAMPAIGN2_DONE
