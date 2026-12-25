#!/bin/bash
# real.sh A|B [SCRIPT...]: the real programs on the mount, one fresh server each.
# After each: what this mount shows is compared, byte for byte with owners and
# modes, with the files on the server's disk.
SIDE=$1; shift; . /opt/eh/common.sh
[ $# -gt 0 ] || set -- git npm builds tarsync postgres wal redis packages
export SERVER CLIENT2= MNT=/mnt/t
export RESTART="ssh -o BatchMode=yes $SERVER bash $S/server.sh restart"
if [ $SIDE = A ]; then export MTYPE=fuse.glidenfs SPEC=gnfstest OPTS=rw
else export MTYPE=nfs4 SPEC=$SERVER:/v000 OPTS=vers=4.1,proto=tcp,sec=sys,hard; fi
for s; do
    export OUT=/root/results/$SIDE/real/$s; rm -rf $OUT; mkdir -p $OUT
    server_start || { echo "$s: server start failed"; continue; }
    mnt $MNT || { echo "$s: mount failed"; continue; }
    before=$(counts); t0=$(date +%s)
    timeout ${LIMIT:-1800} bash $S/$s.sh >$OUT/run.log 2>&1
    rc=$?
    docker rm -f pg redis >/dev/null 2>&1
    cd /
    awk '$2 ~ "^/mnt/t/" {print $2}' /proc/mounts | sort -r | xargs -r umount -l
    sleep 2
    mountpoint -q $MNT || mnt $MNT
    timeout 600 python3 -I $S/manifest.py $MNT >$OUT/mount.manifest 2>$OUT/manifest.err || echo "manifest of the mount failed" >>$OUT/manifest.err
    down $MNT
    remote python3 -I $S/manifest.py /data/real/e1/v000 >$OUT/server.manifest 2>>$OUT/manifest.err || echo "manifest of the server failed" >>$OUT/manifest.err
    if cmp -s $OUT/mount.manifest $OUT/server.manifest && [ -s $OUT/server.manifest ]; then same="SAME $(wc -l <$OUT/server.manifest)"
    else same=DIFFER; diff $OUT/mount.manifest $OUT/server.manifest | head -40 >$OUT/manifest.diff; fi
    echo "$s exit=$rc $(($(date +%s) - t0))s pass=$(command grep -c ^PASS $OUT/verdicts) fail=$(command grep -c ^FAIL $OUT/verdicts) tree=$same counts(applied,-,grants,givebacks,requests,lost)=$(delta "$before" "$(counts)" | tr ' ' ,)" | tee -a /root/results/$SIDE/real/summary.txt
    command grep ^FAIL $OUT/verdicts
    server_stop >$OUT/server.log
    [ $SIDE = B ] || { tail -c 200000 /var/tmp/eh/client-test.log >$OUT/client.log; }
done
echo REAL-DONE $SIDE
