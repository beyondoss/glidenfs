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
install -m755 "$bin/glidenfs" "$bin/glidenfs-prepare" /usr/local/bin/
pkill -x -u 5000 glidenfs 2>/dev/null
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
mkdir -p /sys/fs/cgroup/gnfs-sweep
/usr/local/bin/glidenfs-prepare --user 5000:5000 --cgroup /sys/fs/cgroup/gnfs-sweep \
    --export "$ip" 20501 /srv/sweep/e1 "$ip" 280000000 \
    --export "$ip" 20502 /srv/sweep/e2 "$ip" 282000000 --root-squash \
    --export "$ip" 20503 /srv/sweep/e3 "$ip" 284000000 --identity 1000:1000 \
    --export "$ip" 20504 /srv/sweep/e4 "$ip" 286000000 --any-port \
    -- /usr/local/bin/glidenfs --recovery --attested </dev/null >/tmp/sweep.said 2>/tmp/sweep.err &
server=$!
for _ in $(seq 100); do grep -qx READY /tmp/sweep.said && break; sleep 0.2; done
if grep -qx READY /tmp/sweep.said; then
    timeout 300 python3 "$here/sweep.py" "$ip" 20501 20502 20503 20504
    rc=$?
    # A server restart between an UNSTABLE write and its COMMIT. The default
    # export's process is every process of its first host id.
    mkdir /srv/sweep/e1/v000/reclaim && chown 1000:1000 /srv/sweep/e1/v000/reclaim
    timeout 300 python3 "$here/reclaim.py" "$ip" 20501 v000 reclaim 'pkill -9 -u 280000000' || rc=1
else
    echo "FAIL the server did not start"; rc=1
fi
kill -TERM $server 2>/dev/null
wait $server 2>/dev/null
# A switch that failed or nested ends the process; say so.
if grep -a 'stopping:' /tmp/sweep.err; then rc=1; fi
[ $rc = 0 ] || tail -5 /tmp/sweep.err
exit $rc
