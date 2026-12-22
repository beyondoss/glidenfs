#!/usr/bin/env bash
# reclaim.py against Linux nfsd and against this server without real owners
# (which is the files' owner and has no override): both refuse the reclaim.
# Root only, on a machine that is thrown away.
#
#   sudo bash verify/owners/reclaim-baseline.sh BINDIR
set -uo pipefail
bin=${1:?BINDIR}
here=$(cd "$(dirname "$0")" && pwd)
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
mkdir -p /srv/nfsd/reclaim && chown 1000:1000 /srv/nfsd/reclaim
echo '/srv/nfsd *(rw,sync,fsid=0,no_root_squash,no_subtree_check,insecure)' >/etc/exports
systemctl restart nfs-server
echo "== nfsd"
timeout 400 python3 "$here/reclaim.py" "$ip" 2049 "" reclaim 'systemctl restart nfs-server'
rm -rf /srv/nfsd/reclaim/*
systemctl stop nfs-server
echo "== glidenfs without real owners"
rm -rf /srv/plain && mkdir -p /srv/plain/v000/reclaim
head -c 32 /dev/urandom >/srv/plain/.glidenfs-key
printf GNFSNEW1 >/srv/plain/.glidenfs-epoch
chmod 600 /srv/plain/.glidenfs-key /srv/plain/.glidenfs-epoch
chown -R 1000:1000 /srv/plain
serve() {
    setpriv --reuid 1000 --regid 1000 --clear-groups "$bin/glidenfs" --recovery --attested \
        "$ip" 20601 /srv/plain "$ip" >/tmp/plain.said 2>/tmp/plain.err </dev/null &
    for _ in $(seq 100); do grep -qx READY /tmp/plain.said && return; sleep 0.2; done
    tail -3 /tmp/plain.err
}
serve
timeout 400 python3 "$here/reclaim.py" "$ip" 20601 v000 reclaim 'pkill -9 -u 1000 -x glidenfs'&
client=$!
# The restart command only stops it: start it again.
for _ in $(seq 100); do pgrep -u 1000 -x glidenfs >/dev/null || break; sleep 0.2; done
sleep 1
serve
wait $client
pkill -9 -u 1000 -x glidenfs
true
