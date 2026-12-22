#!/usr/bin/env bash
# What root makes on the mount, against Linux nfsd with no_root_squash: unpack
# an archive with mixed owners, set-ID files, setgid directories and symlinks,
# and install a package with such files; `stat` of every entry must match.
# Root only, on a machine that is thrown away.
#
#   sudo bash verify/owners/setgid-compare.sh BINDIR
set -uo pipefail
bin=${1:?BINDIR}
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
w=/srv/compare
rm -rf $w /var/lib/glidenfs && mkdir -p $w/src $w/pkg/DEBIAN $w/pkg/opt/app/shared /mnt/n /mnt/g
chmod 755 /srv $w
# The archive.
(
    cd $w/src || exit 1
    mkdir sg plain
    for f in own-setgid foreign-setgid foreign-setgid-noexec setuid both; do : >$f; done
    chown 0:50 sg foreign-setgid foreign-setgid-noexec
    chown 1000:3000 setuid both plain
    chown 0:0 own-setgid
    chmod 2775 sg
    chmod 2755 own-setgid foreign-setgid
    chmod 2644 foreign-setgid-noexec
    chmod 4755 setuid
    chmod 6750 both
    : >sg/child
    ln -s setuid link && chown -h 1000:3000 link
    tar -cf $w/archive.tar .
)
# The package.
printf 'Package: compare\nVersion: 1\nArchitecture: all\nMaintainer: t <t@invalid>\nDescription: setgid files\n' >$w/pkg/DEBIAN/control
: >$w/pkg/opt/app/tool
: >$w/pkg/opt/app/helper
chown 0:50 $w/pkg/opt/app/tool $w/pkg/opt/app/shared
chown 1000:3000 $w/pkg/opt/app/helper
chmod 2755 $w/pkg/opt/app/tool
chmod 2775 $w/pkg/opt/app/shared
chmod 4750 $w/pkg/opt/app/helper
dpkg-deb -b $w/pkg $w/compare.deb >/dev/null

work() { # mount
    mkdir $1/tar $1/root
    tar -C $1/tar -xpf $w/archive.tar || return 1
    mkdir -p $1/root/var/lib/dpkg/info $1/root/var/lib/dpkg/updates
    : >$1/root/var/lib/dpkg/status
    dpkg --root=$1/root --log=/dev/null -i $w/compare.deb >/tmp/dpkg.out 2>&1 || { tail -5 /tmp/dpkg.out; return 1; }
    (cd $1 && find tar root/opt | sort | xargs stat -c '%a %u:%g %F %n')
}

mkdir -p /srv/nfsd-compare && chmod 755 /srv/nfsd-compare
echo '/srv/nfsd-compare *(rw,sync,fsid=0,no_root_squash,no_subtree_check,insecure)' >/etc/exports
systemctl restart nfs-server
mount -t nfs4 -o vers=4.1,sec=sys "$ip:/" /mnt/n || exit 1
work /mnt/n >$w/nfsd.stat || { echo "FAIL on nfsd"; exit 1; }
umount /mnt/n && systemctl stop nfs-server

mkdir -p $w/e/v000 $w/e/private && chmod 700 $w/e $w/e/private && chmod 755 $w/e/v000
head -c 32 /dev/urandom >$w/e/private/.glidenfs-key
printf GNFSNEW1 >$w/e/private/.glidenfs-epoch
chmod 600 $w/e/private/.glidenfs-key $w/e/private/.glidenfs-epoch
chown -R 4294967294:4294967294 $w/e/private
"$bin/glidenfs-prepare" --user 5000:5000 --export "$ip" 20801 $w/e "$ip" 290000000 \
    -- "$bin/glidenfs" --recovery --attested </dev/null >/tmp/compare.said 2>/tmp/compare.err &
server=$!
for _ in $(seq 100); do grep -qx READY /tmp/compare.said && break; sleep 0.2; done
mount -t nfs4 -o vers=4.1,port=20801,proto=tcp,sec=sys "$ip:/v000" /mnt/g || { tail -5 /tmp/compare.err; exit 1; }
work /mnt/g >$w/ours.stat
rc=$?
umount /mnt/g
kill -TERM $server
wait $server 2>/dev/null
if [ $rc = 0 ] && diff $w/nfsd.stat $w/ours.stat; then
    echo "PASS setgid compare: $(wc -l <$w/ours.stat) entries as nfsd has them"
    grep -E '^[2467][0-7]{3} ' $w/ours.stat
else
    echo "FAIL setgid compare"
    exit 1
fi
