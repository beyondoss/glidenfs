#!/bin/bash
# two.sh A|B [ROUNDS]: two mounts of one volume, in one folder at once, both on
# this machine (our client: two processes, two owners, two rings).
SIDE=$1 rounds=${2:-2}; . /opt/eh/common.sh
out=/root/results/$SIDE/two; rm -rf $out; mkdir -p $out
M=/mnt/two
M2=/mnt/two2
server_start $CLIENT || { echo "server start failed"; exit 1; }
if [ $SIDE = B ]; then mnt() { mkdir -p $1; mount -t nfs4 -o vers=4.1,proto=tcp,sec=sys,hard,nosharecache $SERVER:/v000 $1; }; fi
mnt $M || exit 1
chmod 777 $M
mnt $M2 || { echo "second mount failed"; exit 1; }
for r in $(seq $rounds); do
    mkdir -p $M/r$r/shared
    before=$(counts); t0=$(date +%s)
    timeout 1200 python3 -I /opt/eh/two.py $M/r$r/shared a >$out/r$r-a.log 2>&1 &
    pa=$!
    timeout 1200 python3 -I /opt/eh/two.py $M2/r$r/shared b >$out/r$r-b.log 2>&1; rb=$?
    wait $pa; ra=$?
    echo "round $r two.py a=$ra b=$rb $(($(date +%s) - t0))s counts=$(delta "$before" "$(counts)")" | tee -a $out/summary.txt
    command grep -h WRONG $out/r$r-[ab].log | head -20
    for t in basic general; do
        f=-b; [ $t = general ] && f=-g
        before=$(counts)
        (cd /root/cthon04 && timeout 900 ./runtests $f -f $M/r$r/ct-$t-a) >$out/r$r-ct-$t-a.log 2>&1 &
        pa=$!
        (cd /root/cthon04 && timeout 900 ./runtests $f -f $M2/r$r/ct-$t-b) >$out/r$r-ct-$t-b.log 2>&1; rb=$?
        wait $pa; ra=$?
        echo "round $r cthon $t a=$ra b=$rb counts=$(delta "$before" "$(counts)")" | tee -a $out/summary.txt
    done
done
# Both mounts and the server's disk, the whole volume.
sleep 3
python3 -I $S/manifest.py $M >$out/a.manifest 2>$out/manifest.err
python3 -I $S/manifest.py $M2 >$out/b.manifest 2>>$out/manifest.err
down $M test
down $M2 test2
remote python3 -I $S/manifest.py /data/real/e1/v000 >$out/server.manifest 2>>$out/manifest.err
for m in a b; do
    if cmp -s $out/$m.manifest $out/server.manifest && [ -s $out/server.manifest ]; then echo "tree $m SAME $(wc -l <$out/server.manifest)"
    else echo "tree $m DIFFER"; diff $out/$m.manifest $out/server.manifest | head -20; fi
done | tee -a $out/summary.txt
server_stop >$out/server.log
tail -c 200000 /var/tmp/eh/client-test.log >$out/client-a.log 2>/dev/null
tail -c 2000000 /var/tmp/eh/client-test2.log >$out/client-b.log 2>/dev/null
echo TWO-DONE $SIDE
