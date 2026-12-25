#!/bin/bash
# Root, on the client of side A: counts the requests the kernel sends our client
# (tracepoint fuse:fuse_request_send, by opcode), once a second.
#   sample.sh start | stop | total
t=/sys/kernel/tracing; e=$t/events/fuse/fuse_request_send
mountpoint -q $t || mount -t tracefs tracefs $t
total() { awk '/^\{ opcode:/{n+=$NF} END{print n+0}' $e/hist; }
case $1 in
start)
  [ -e $e/hist ] || { echo "no tracepoint"; exit 1; }
  grep -q '^hist:' $e/trigger || echo 'hist:keys=opcode' >$e/trigger
  mkdir -p /var/tmp/eh
  setsid bash -c 'while :; do read -r up _ </proc/uptime; echo "$up $(awk "/^\{ opcode:/{n+=\$NF} END{print n+0}" '"$e"'/hist)"; sleep 1; done >>/var/tmp/eh/fuse.tsv' </dev/null >/dev/null 2>&1 &
  echo $! >/run/eh-sample.pid ;;
stop) kill -- -"$(cat /run/eh-sample.pid)" 2>/dev/null; cat $e/hist >/var/tmp/eh/fuse-by-opcode.txt ;;
total) total ;;
esac
