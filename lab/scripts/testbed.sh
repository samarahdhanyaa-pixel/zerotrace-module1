#!/bin/bash
# ZeroTrace+ lab testbed: 3 Linux network namespaces on one bridge.
#   att = attacker 10.0.0.1 (runs nmap)   vic = victim 10.0.0.2 (services)   cli = benign client 10.0.0.3
# Usage: testbed.sh up | down | fw_on | fw_off
set -e
up() {
  ip link add br0 type bridge 2>/dev/null || true
  ip link set br0 up
  i=1
  for ns in att vic cli; do
    ip netns add $ns
    ip link add v_$ns type veth peer name eth0 netns $ns
    ip link set v_$ns master br0; ip link set v_$ns up
    ip -n $ns addr add 10.0.0.$i/24 dev eth0
    ip -n $ns link set eth0 up; ip -n $ns link set lo up
    ip netns exec $ns ethtool -K eth0 tx off rx off tso off gso off gro off >/dev/null 2>&1 || true
    i=$((i+1))
  done
  # victim services: TCP 22 (ssh), 80 + 8080 (http), 21 (ftp-like banner); UDP 53 (dns), 123 (udp echo)
  mkdir -p /run/sshd
  ip netns exec vic /usr/sbin/sshd -o ListenAddress=10.0.0.2 -o PidFile=/run/sshd_vic.pid
  ip netns exec vic bash -c 'cd /tmp && nohup python3 -m http.server 80 --bind 10.0.0.2 >/dev/null 2>&1 &'
  ip netns exec vic bash -c 'cd /tmp && nohup python3 -m http.server 8080 --bind 10.0.0.2 >/dev/null 2>&1 &'
  ip netns exec vic bash -c 'nohup python3 /home/claude/lab/scripts/banner_ftp.py >/dev/null 2>&1 &'
  ip netns exec vic dnsmasq --interface=eth0 --bind-interfaces --no-resolv --address=/lab.local/10.0.0.2 --pid-file=/run/dnsmasq_vic.pid
  ip netns exec vic bash -c 'nohup python3 /home/claude/lab/scripts/udp_echo.py >/dev/null 2>&1 &'
}
fw_on() {  # like CIC "firewall on": drop everything except the open service ports
  ip netns exec vic iptables -F INPUT
  ip netns exec vic iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  ip netns exec vic iptables -A INPUT -i lo -j ACCEPT
  for p in 21 22 80 8080; do ip netns exec vic iptables -A INPUT -p tcp --dport $p -j ACCEPT; done
  for p in 53 123; do ip netns exec vic iptables -A INPUT -p udp --dport $p -j ACCEPT; done
  ip netns exec vic iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
  ip netns exec vic iptables -A INPUT -j DROP
}
fw_off() { ip netns exec vic iptables -F INPUT; }
down() {
  pkill -f "sshd -o ListenAddress=10.0.0.2" || true; pkill -f "http.server" || true
  pkill -f banner_ftp.py || true; pkill -f udp_echo.py || true; pkill -f "dnsmasq --interface=eth0" || true
  for ns in att vic cli; do ip netns del $ns 2>/dev/null || true; ip link del v_$ns 2>/dev/null || true; done
  ip link del br0 2>/dev/null || true
}
$1
