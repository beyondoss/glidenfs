#!/usr/bin/env bash
# One real-client script against one server, from the client, as root. The
# server machine has these scripts in the same place and root ssh from here.
#
#   run.sh nfsd|owners|red|red2 SCRIPT [owner|auto]   red, red2: owners with faulted binaries
#                                                the last argument is xfstests' set
#
# SERVER, CLIENT (private addresses) and BINDIR, REDDIR (on the server) come
# from /root/real.env. Results: /root/results/KIND/SCRIPT.
set -uo pipefail
kind=${1:?} script=${2:?}
here=$(cd "$(dirname "$0")" && pwd)
. /root/real.env
export SERVER CLIENT2
remote() { ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$SERVER" "$@"; }
bin=$BINDIR server=$kind
[ "$kind" = red ] && bin=$REDDIR server=owners
[ "$kind" = red2 ] && bin=${REDDIR}2 server=owners
export MNT=/mnt/t OUT=/root/results/$kind/$script
export CLIENT2=${CLIENT2:-} RESTART="ssh -o BatchMode=yes $SERVER bash $here/server.sh restart"
[ -z "${MOUNT_OPTS:-}" ] || OUT=/root/results/$kind/$script-$MOUNT_OPTS
[ "$script" = xfstests ] || rm -rf "$OUT"
[ -f "$here/$script.sh" ] || { echo "FAIL $script: no such script"; exit 1; }
mkdir -p $MNT "$OUT"
ips=$SERVER
[ "$script" = xfstests ] && ips="$SERVER $SERVER2"
remote bash $here/server.sh start $server "$bin" $CLIENT${CLIENT2:+,$CLIENT2} $ips >/dev/null || { echo "FAIL server start"; exit 1; }
if [ "$script" = xfstests ]; then
    # Its own mounts, a test and a scratch export; SET is owner or auto.
    OUT=/root/results/$kind/xfstests bash "$here/xfstests.sh" $server $SERVER $SERVER2 "${3:-owner}"
    exit
fi
[ $server = nfsd ] && spec=$SERVER:/data/real/e1/v000 || spec=$SERVER:/v000
export SPEC=$spec OPTS=vers=4.1,proto=tcp,sec=sys,hard${MOUNT_OPTS:+,$MOUNT_OPTS}
mount -t nfs4 -o $OPTS "$SPEC" $MNT || { echo "FAIL mount"; exit 1; }
timeout ${LIMIT:-1500} bash "$here/$script.sh"
rc=$?
[ $rc = 124 ] && echo "FAIL $script: no end after ${LIMIT:-1500}s" | tee -a "$OUT/verdicts"
cd /
docker rm -f pg >/dev/null 2>&1
umount -R $MNT 2>/dev/null || umount -fl $MNT
remote "bash $here/server.sh stop; grep -a -E 'stopping:|ERROR|WARN' /var/tmp/glide.err | tail -5" >"$OUT/server.log" 2>&1
# No verdict is no pass: the script must have said PASS and never FAIL.
if grep -q '^PASS' "$OUT/verdicts" 2>/dev/null && ! grep -q '^FAIL' "$OUT/verdicts" && [ $rc = 0 ]; then
    echo "$kind $script: PASS"
else
    echo "$kind $script: FAIL (exit $rc)"
    exit 1
fi
