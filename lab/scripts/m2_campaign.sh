#!/bin/bash
# Module 2 "Glitch or Hack?" campaign: 12 scenarios x 5 repeats, 50 s episodes, one pcap each.
cd /home/claude/lab; OUT=m2; MAN=$OUT/results/manifest.csv
echo "ep_id,scenario,label,rep,cond_start,cond_end,pcap" > $MAN
# extra clients for the busy day
for i in 4 5 6 7; do ns=cl$i; ip netns add $ns 2>/dev/null
  ip link add v_$ns type veth peer name eth0 netns $ns 2>/dev/null; ip link set v_$ns master br0; ip link set v_$ns up
  ip -n $ns addr add 10.0.0.$i/24 dev eth0 2>/dev/null; ip -n $ns link set eth0 up; ip -n $ns link set lo up; done
ip netns exec vic bash -c 'head -c 1000000 /dev/urandom > /tmp/big.bin'
bash scripts/testbed.sh fw_off
start_services() {
  pgrep -f "http.server 80 " >/dev/null || ip netns exec vic bash -c 'cd /tmp && nohup python3 -m http.server 80 --bind 10.0.0.2 >/dev/null 2>&1 &'
  pgrep -f "http.server 8080" >/dev/null || ip netns exec vic bash -c 'cd /tmp && nohup python3 -m http.server 8080 --bind 10.0.0.2 >/dev/null 2>&1 &'
  pgrep -f "dnsmasq --interface=eth0" >/dev/null || ip netns exec vic dnsmasq --interface=eth0 --bind-interfaces --no-resolv --address=/lab.local/10.0.0.2 --pid-file=/run/dnsmasq_vic.pid
}
# (kernel here has no netem) loss = random drops in the victim's firewall; congestion = token-bucket slow link
loss() { ip netns exec vic iptables -I INPUT -m statistic --mode random --probability $1 -j DROP
         ip netns exec vic iptables -I OUTPUT -m statistic --mode random --probability $1 -j DROP; }
slowlink() { tc qdisc replace dev v_vic root tbf rate $1 burst 16kbit latency 600ms
             ip netns exec vic tc qdisc replace dev eth0 root tbf rate $1 burst 16kbit latency 600ms; }
clear_netem() { tc qdisc del dev v_vic root 2>/dev/null; ip netns exec vic tc qdisc del dev eth0 root 2>/dev/null
                ip netns exec vic iptables -F INPUT; ip netns exec vic iptables -F OUTPUT; }
pkill -f m2_benign.py; pkill -f benign.py
ip netns exec cli nohup python3 scripts/m2_benign.py 10.0.0.3 0.7 1 0 >/dev/null 2>&1 &   # the everyday user, always on
SCEN="NORMAL:NORMAL BUSY:BUSY LOSS:GLITCH CONGESTION:GLITCH OUTAGE:GLITCH FLAP:GLITCH SCAN_SYN:ATTACK SCAN_CONNECT:ATTACK SCAN_UDP:ATTACK SCAN_SLOW:ATTACK SYN_FLOOD:ATTACK SCAN_DURING_LOSS:ATTACK"
E=0
for rep in 1 2 3 4 5; do
 for sl in $SCEN; do
  sc=${sl%%:*}; lab=${sl##*:}; E=$((E+1)); id=$(printf "E%03d" $E); p=$OUT/pcaps/$id.pcap
  start_services; clear_netem; ip link set v_vic up
  tcpdump -i br0 -U -n -w $p >/dev/null 2>&1 & TD=$!
  sleep 5; cs=$(date +%s.%N)
  case $sc in
   NORMAL) sleep 40;;
   BUSY) for i in 4 5 6 7; do ip netns exec cl$i nohup python3 scripts/m2_benign.py 10.0.0.$i 3 $((rep*10+i)) 1 >/dev/null 2>&1 & done
         ip netns exec cli nohup python3 scripts/m2_benign.py 10.0.0.3 3 $((rep*10+3)) 1 >/dev/null 2>&1 &
         sleep 40; pkill -f "m2_benign.py 10.0.0.[34567] 3 ";;
   LOSS) loss 0.$((10+rep*4)); sleep 40; clear_netem;;
   CONGESTION) slowlink $((400-rep*50))kbit; ip netns exec cli nohup python3 scripts/m2_benign.py 10.0.0.3 0.7 $((rep+90)) 1 >/dev/null 2>&1 &
               sleep 40; pkill -f "m2_benign.py 10.0.0.3 0.7 $((rep+90)) 1"; clear_netem;;
   OUTAGE) pkill -f "http.server"; pkill -f "dnsmasq --interface=eth0"; sleep 40; start_services;;
   FLAP) end=$(( $(date +%s)+40 )); while [ $(date +%s) -lt $end ]; do ip link set v_vic down; sleep 3; ip link set v_vic up; sleep 4; done;;
   SCAN_SYN) sleep 5; ip netns exec att nmap -Pn -n -T4 -sS 10.0.0.2 >/dev/null 2>&1; sleep 30;;
   SCAN_CONNECT) sleep 5; ip netns exec att nmap -Pn -n -T4 -sT 10.0.0.2 >/dev/null 2>&1; sleep 30;;
   SCAN_UDP) sleep 5; timeout 35 ip netns exec att nmap -Pn -n -T4 -sU -F 10.0.0.2 >/dev/null 2>&1; sleep 2;;
   SCAN_SLOW) timeout 40 ip netns exec att nmap -Pn -n -sS -p 1-200 --scan-delay 400ms --max-retries 1 10.0.0.2 >/dev/null 2>&1;;
   SYN_FLOOD) sleep 5; timeout 25 ip netns exec att hping3 -S -p 80 -i u2000 -q 10.0.0.2 >/dev/null 2>&1; sleep 10;;
   SCAN_DURING_LOSS) loss 0.20; sleep 5; ip netns exec att nmap -Pn -n -T4 -sS 10.0.0.2 >/dev/null 2>&1; sleep 30; clear_netem;;
  esac
  ce=$(date +%s.%N); sleep 5; kill $TD; wait $TD 2>/dev/null
  echo "$id,$sc,$lab,$rep,$cs,$ce,$p" >> $MAN; echo "$(date +%T) $id $sc $lab rep$rep"
 done
done
clear_netem; start_services; echo M2_DONE
