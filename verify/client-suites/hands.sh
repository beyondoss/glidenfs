#!/bin/bash
# hands.sh A: hands.py over two mounts of our client, what each answered
# itself, and the trees against the server's disk.
SIDE=$1; . /opt/eh/common.sh
out=/root/results/$SIDE/hands; rm -rf $out; mkdir -p $out
M=/mnt/two M2=/mnt/two2
server_start $CLIENT || { echo "server start failed"; exit 1; }
mnt $M && mnt $M2 || { echo "mount failed"; exit 1; }
chmod 777 $M
a=$(applied test) b=$(applied test2)
timeout 1500 python3 -I /opt/eh/hands.py $M $M2 ${2:-30} >$out/hands.log 2>&1
echo "hands rc=$?"; command grep -c ^turn $out/hands.log; command grep -m10 WRONG $out/hands.log; tail -1 $out/hands.log
echo "answered here: first=$(($(applied test) - a)) second=$(($(applied test2) - b))"
sleep 3
python3 -I $S/manifest.py $M >$out/a.manifest; python3 -I $S/manifest.py $M2 >$out/b.manifest
down $M test; down $M2 test2
remote python3 -I $S/manifest.py /data/real/e1/v000 >$out/server.manifest
for m in a b; do cmp -s $out/$m.manifest $out/server.manifest && echo "tree $m SAME $(wc -l <$out/server.manifest)" || { echo "tree $m DIFFER"; diff $out/$m.manifest $out/server.manifest | head; }; done
server_stop >$out/server.log
tail -c 1000000 /var/tmp/eh/client-test.log >$out/client-a.log; tail -c 1000000 /var/tmp/eh/client-test2.log >$out/client-b.log
echo HANDS-DONE
