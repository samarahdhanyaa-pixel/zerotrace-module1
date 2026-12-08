#!/bin/bash
# Convert every pcap to flows with both CICFlowMeter versions (tool default timeouts: 120 s flow, 5 s activity).
CP=/usr/share/java/commons-io.jar:/usr/share/java/commons-lang3.jar:/usr/share/java/commons-math3.jar:/usr/share/java/slf4j-api.jar:/usr/share/java/slf4j-jdk14.jar:/usr/share/java/guava.jar
cd /tmp/cfm
for v in orig fixed; do
  mkdir -p /home/claude/lab/flows/$v
  for p in ${PCAPS:-/home/claude/lab/pcaps/*.pcap}; do
    b=$(basename $p .pcap)
    java -Djava.library.path=$v/jnetpcap/linux/jnetpcap-1.4.r1425 -cp build_$v/classes:$CP:$v/jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar \
      cic.cs.unb.ca.ifm.ZtCmd $p /home/claude/lab/flows/$v/$b.csv > /dev/null 2>&1
    echo "$v $b $(($(wc -l < /home/claude/lab/flows/$v/$b.csv)-1))"
  done
done
