#!/bin/bash
# cthon.sh A|B: Connectathon basic, general, special, lock over the mount.
SIDE=$1; . /opt/eh/common.sh
out=/root/results/$SIDE/cthon; rm -rf $out; mkdir -p $out
server_start || { echo "server start failed"; exit 1; }
M=/mnt/cthon
mnt $M || exit 1
chmod 777 $M
printf 'test\texit\tseconds\tapplied_test\tapplied_scr\tgrants\tgivebacks\trequests\tlost_lines\n' >$out/counts.tsv
for t in basic general special lock; do
    case $t in basic) f=-b ;; general) f=-g ;; special) f=-s ;; lock) f=-l ;; esac
    before=$(counts); t0=$(date +%s)
    (cd /root/cthon04 && timeout 1800 ./runtests $f -f $M/ct-$t) >$out/$t.log 2>&1
    rc=$?; sleep 2
    echo "$t $rc $(($(date +%s) - t0)) $(delta "$before" "$(counts)")" | tr ' ' '\t' >>$out/counts.tsv
    echo "cthon $SIDE $t exit $rc"
done
down $M
server_stop >$out/server.log
cat $out/counts.tsv
echo CTHON-DONE $SIDE
