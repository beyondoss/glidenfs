#!/usr/bin/env bash
# Set-group-id on what is made under a loan, on a confined server: the same
# work on a lent folder of this crate's client, on a local ext4 and on Linux
# nfsd must leave the same modes and groups on the server's disk. The work runs
# with the server stopped, so that all of it goes by the holder's log; the
# folder is then given back to a plain mount. Root only, on a machine that is
# thrown away.
#
#   sudo bash verify/owners/setgid-lent.sh BINDIR
#   BINDIR holds glidenfs (feature fixture), glidenfs-prepare and br_mount
set -uo pipefail
bin=${1:?BINDIR}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root on a throwaway machine"; exit 2; }
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
w=/srv/lent-setgid
fail() { echo "FAIL setgid lent: $*"; for f in $w/server.err $w/mount.err; do [ -f $f ] && { echo "== $f"; tail -n 15 $f; }; done; exit 1; }
rm -rf $w && mkdir -p $w/ring /mnt/lent /mnt/plain && chmod 755 /srv $w

work() {
    mkdir sg && chgrp 50 sg && chmod 2775 sg &&
        mkdir sg/sub &&
        touch sg/file && chmod 2755 sg/file &&
        touch sg/mand && chmod 2644 sg/mand &&
        touch late && chmod 2644 late && chgrp 50 late
}
modes() { find sg late | sort | xargs stat -c '%a %u:%g %n'; }

echo "on ext4 and on nfsd"
sh "$here/ext4root.sh" $w/local || fail "no ext4"
(cd $w/local && work && modes) >$w/ext4.stat || fail "on ext4"

mkdir -p /srv/nfsd-lent && rm -rf /srv/nfsd-lent/* && chmod 755 /srv/nfsd-lent
echo '/srv/nfsd-lent *(rw,sync,fsid=0,no_root_squash,no_subtree_check,insecure)' >/etc/exports
systemctl restart nfs-server
mount -t nfs4 -o vers=4.1,sec=sys "$ip:/" /mnt/plain || fail "no nfsd mount"
(cd /mnt/plain && work) || fail "on nfsd"
umount /mnt/plain
systemctl stop nfs-server
(cd /srv/nfsd-lent && modes) >$w/nfsd.stat

# Room for more than one grant keeps (434 MiB), or the loan takes it all.
sh "$here/ext4root.sh" $w/e 4G || fail "no ext4"
mkdir -p $w/e/v000 $w/e/private && chmod 700 $w/e $w/e/private && chmod 755 $w/e/v000
head -c 32 /dev/urandom >$w/e/private/.glidenfs-key
printf GNFSNEW1 >$w/e/private/.glidenfs-epoch
chmod 600 $w/e/private/.glidenfs-key $w/e/private/.glidenfs-epoch
chown -R 4294967294:4294967294 $w/e/private
mkdir -p /sys/fs/cgroup/gnfs-lent-setgid
"$bin/glidenfs-prepare" --user 5000:5000 --cgroup /sys/fs/cgroup/gnfs-lent-setgid \
    --export "$ip" 20802 $w/e "$ip" 290000000 \
    -- "$bin/glidenfs" --recovery --attested --owners </dev/null >$w/server.said 2>$w/server.err &
server=$!
for _ in $(seq 100); do grep -qx READY $w/server.said && break; sleep 0.2; done
grep -qx READY $w/server.said || fail "the server did not start"

tree() { local p=$1 c; echo "$p"; for c in $(cat /proc/"$p"/task/*/children 2>/dev/null); do tree "$c"; done; }
pids=
stop() { pids=$(tree $server); kill -STOP $pids; }
go() { kill -CONT $pids; }
# Run a command with the server stopped, for at most $1 tenths of a second.
# Success: it ended well without the server. The server goes on either way, so
# a call that cannot be killed while it waits for an answer gets one.
alone() {
    local tenths=$1 p ended=
    shift
    stop
    "$@" &
    p=$!
    for _ in $(seq "$tenths"); do kill -0 $p 2>/dev/null || break; sleep 0.1; done
    kill -0 $p 2>/dev/null || ended=1
    go
    wait $p && [ -n "$ended" ]
}
echo "waiting for the loan"
mounted=
trap 'go 2>/dev/null; umount -l /mnt/lent /mnt/plain 2>/dev/null; kill $mounted $server 2>/dev/null' EXIT

"$bin/br_mount" /mnt/lent $w/ring "$ip:20802" v000 2>$w/mount.err &
mounted=$!
for _ in $(seq 100); do timeout 5 mountpoint -q /mnt/lent && break; sleep 0.2; done
timeout 30 stat /mnt/lent >/dev/null || fail "not mounted"
cd /mnt/lent || fail "not mounted"
lent=
for i in $(seq 150); do
    touch "seen$i" || fail "the mount does not work"
    if alone 20 touch "probe$i"; then lent=1; break; fi
    sleep 1
done
[ -n "$lent" ] || fail "never lent"
export -f work
echo "lent: the work runs with the server stopped"
alone 300 bash -c work || fail "the work needed the server"
modes >$w/holder.stat
echo "a plain mount looks, and the folder is given back"
mount -t nfs4 -o vers=4.1,port=20802,proto=tcp,sec=sys "$ip:/v000" /mnt/plain || fail "no plain mount"
(cd /mnt/plain && modes) >$w/plain.stat || fail "on the plain mount"
(cd $w/e/v000 && modes) >$w/disk.stat
cd /
if diff $w/ext4.stat $w/nfsd.stat && diff $w/ext4.stat $w/holder.stat && diff $w/ext4.stat $w/plain.stat; then
    # On the disk the owners are the window's ids: the modes are what is compared.
    diff <(awk '{print $1, $3}' $w/ext4.stat) <(awk '{print $1, $3}' $w/disk.stat) || fail "on the server's disk"
    echo "PASS setgid lent: as ext4 and nfsd have it"
    cat $w/ext4.stat
else
    fail "modes differ"
fi
