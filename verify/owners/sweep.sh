#!/usr/bin/env bash
# Start four exports with real owners and run sweep.py against them: default,
# root squash, forced identity, any source port. Root only, on a machine that
# is thrown away (it writes /srv/sweep).
#
#   sudo bash verify/owners/sweep.sh BINDIR
set -uo pipefail
bin=${1:?BINDIR}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root on a throwaway machine"; exit 2; }
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
sock=/run/gnfs-sweep.sock
pkill -f "[c]ontrol $sock" 2>/dev/null
sh "$(dirname "$0")/ext4root.sh" -u /srv/sweep
rm -rf /srv/sweep /var/lib/glidenfs && mkdir -p /srv/sweep && chmod 755 /srv /srv/sweep
for n in 1 2 3 4; do
    root=/srv/sweep/e$n
    sh "$(dirname "$0")/ext4root.sh" "$root" || exit 1
    mkdir -p "$root/v000" "$root/private"
    chmod 700 "$root" "$root/private"
    chmod 755 "$root/v000"
    head -c 32 /dev/urandom >"$root/private/.glidenfs-key"
    printf GNFSNEW1 >"$root/private/.glidenfs-epoch"
    chmod 600 "$root/private/.glidenfs-key" "$root/private/.glidenfs-epoch"
    chown -R 4294967294:4294967294 "$root/private"
done
# Root's group may write the squashed export's root: squash must take it away.
chmod 775 /srv/sweep/e2/v000
chown 1000:1000 /srv/sweep/e3/v000
start() {
    bash "$here/serve.sh" "$bin/glidenfs" "$sock" 268435456 --recovery --attested -- \
        "$ip 20501 /srv/sweep/e1 $ip" \
        "$ip 20502 /srv/sweep/e2 $ip squash" \
        "$ip 20503 /srv/sweep/e3 $ip identity=1000:1000" \
        "$ip 20504 /srv/sweep/e4 $ip any-port" </dev/null >/tmp/sweep.said 2>>/tmp/sweep.err &
}
stop() {
    pkill -TERM -f "[c]ontrol $sock"
    while pgrep -f "[c]ontrol $sock" >/dev/null; do sleep 0.1; done
}
# The server killed, and a new one given the four volumes again.
{
    declare -p bin ip here sock
    declare -f start
    echo ': >/tmp/sweep.said'
    echo 'pkill -9 -f "[c]ontrol $sock"'
    echo 'while pgrep -f "[c]ontrol $sock" >/dev/null; do sleep 0.1; done'
    echo 'start'
    echo 'for _ in $(seq 100); do grep -qx READY /tmp/sweep.said && exit 0; sleep 0.2; done; exit 1'
} >/tmp/sweep-restart.sh
rm -f /tmp/sweep.err
start
for _ in $(seq 100); do grep -qx READY /tmp/sweep.said && break; sleep 0.2; done
if grep -qx READY /tmp/sweep.said; then
    timeout 300 python3 "$here/sweep.py" "$ip" 20501 20502 20503 20504
    rc=$?
    # A server restart between an UNSTABLE write and its COMMIT.
    mkdir /srv/sweep/e1/v000/reclaim && chown 1000:1000 /srv/sweep/e1/v000/reclaim
    timeout 300 python3 "$here/reclaim.py" "$ip" 20501 v000 reclaim 'bash /tmp/sweep-restart.sh' || rc=1
else
    echo "FAIL the server did not start"; rc=1
fi
stop
# A switch that failed or nested ends the process; say so.
if grep -a 'stopping:' /tmp/sweep.err; then rc=1; fi
[ $rc = 0 ] || tail -5 /tmp/sweep.err
exit $rc
