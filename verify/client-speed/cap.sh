#!/bin/sh
# On the server: cap.sh start CLIENT | stop. stop prints the client's calls.
case $1 in
start)
  dev=$(ip -4 -o route get "$2" | sed 's/.* dev \([^ ]*\).*/\1/')
  # A load that failed left its capture running: it would fill the memory.
  [ ! -e /dev/shm/br.pid ] || kill -INT "$(cat /dev/shm/br.pid)" 2>/dev/null
  rm -f /dev/shm/br.pcap
  nohup tcpdump -i "$dev" -s 0 -B 524288 -Z root -w /dev/shm/br.pcap "$([ -e /root/cs/keep ] && echo "tcp port 2049 and host $2" || echo "tcp dst port 2049 and src host $2")" >/dev/null 2>/dev/shm/br.tcpdump &
  echo $! >/dev/shm/br.pid
  for _ in $(seq 50); do grep -q listening /dev/shm/br.tcpdump && exit 0; sleep 0.1; done
  cat /dev/shm/br.tcpdump; exit 1 ;;
stop)
  sleep 2.5  # the capture hands packets over in blocks, up to a second late
  pid=$(cat /dev/shm/br.pid); kill -INT "$pid"
  while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done
  drop=$(awk '/dropped by kernel/{print $1}' /dev/shm/br.tcpdump)
  echo "$(python3 -I /root/cs/wire.py /dev/shm/br.pcap) dropped=$drop"
  [ ! -e /root/cs/keep ] || { mkdir -p /root/pcap && cp /dev/shm/br.pcap "/root/pcap/$2.pcap"; }
  rm -f /dev/shm/br.pcap ;;
esac
