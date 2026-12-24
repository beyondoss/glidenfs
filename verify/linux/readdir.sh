#!/usr/bin/env bash
# readdir.py through the kernel's NFS client on this machine, which must be
# thrown away: against GlideNFS and, where the kernel has it, Linux nfsd on the
# same disk.
#
#   readdir.sh check|time|SCRIPT BINDIR...   each BINDIR: release glidenfs and glidenfs-prepare
#
# SCRIPT is run in place of readdir.py, with the mount point as its argument,
# SRV the directory the export serves and SPEC, PORT what to mount for a second
# client, which may connect from $SECOND.
#
# GlideNFS runs with owners on, as glidenfs-prepare starts it. Root only.
set -uo pipefail
mode=${1:?check|time|SCRIPT}
shift
export SECOND=10.99.1.2
here=$(cd "$(dirname "$0")" && pwd)
ip=10.99.0.1 # an address a tenant path may have
ip addr add $ip/32 dev lo 2>/dev/null
w=$(mktemp -d /srv/readdir.XXXXXX) && chmod 755 "$w"
mkdir -p "$w/n" /mnt/readdir
chmod 1777 "$w/n"
# A release build serves only inside a cgroup it may divide.
echo "+cpu +io +memory +pids" >/sys/fs/cgroup/cgroup.subtree_control
server=
stop() {
    [ -z "$server" ] || { kill "$server" 2>/dev/null; wait "$server" 2>/dev/null; }
    server=
}
cleanup() {
    umount -fl /mnt/readdir 2>/dev/null
    stop
    exportfs -ua 2>/dev/null
    sh "$(dirname "$0")/../owners/ext4root.sh" -u "$w"
    rm -rf "$w"
}
trap cleanup EXIT
rc=0
run() { # label spec port
    mount -t nfs4 -o "vers=4.1,proto=tcp,sec=sys,hard,port=$3" "$2" /mnt/readdir || { echo "FAIL mount $1"; rc=1; return; }
    echo "== $1"
    export SRV=$4 SPEC=$2 PORT=$3
    if [ "$mode" = check ] || [ "$mode" = time ]; then
        timeout -s KILL 600 python3 -I "$here/readdir.py" "$mode" /mnt/readdir || rc=1
    else
        bash "$mode" /mnt/readdir || rc=1
    fi
    rm -rf /mnt/readdir/* || rc=1
    umount /mnt/readdir
}
for bin in "$@"; do
    # A group a server has divided takes no process again: one per server.
    group=$(mktemp -d /sys/fs/cgroup/gnfs-readdir.XXXXXX)
    sh "$(dirname "$0")/../owners/ext4root.sh" -u "$w/e"
    rm -rf "${w:?}/e" "${w:?}/e.img"
    sh "$(dirname "$0")/../owners/ext4root.sh" "$w/e" || exit 1
    mkdir -p "$w/e/v000" "$w/e/private"
    chmod 700 "$w/e" "$w/e/private"
    chmod 755 "$w/e/v000"
    head -c 32 /dev/urandom >"$w/e/private/.glidenfs-key"
    printf GNFSNEW1 >"$w/e/private/.glidenfs-epoch"
    chmod 600 "$w/e/private/.glidenfs-key" "$w/e/private/.glidenfs-epoch"
    chown -R 4294967294:4294967294 "$w/e/private"
    rm -rf /var/lib/glidenfs
    : >"$w/out"
    (
        echo "$BASHPID" >$group/cgroup.procs &&
            exec "$(realpath "$bin")/glidenfs-prepare" --user 5000:5000 --cgroup $group \
                --export "$ip" 20801 "$w/e" "$ip,$SECOND" 290000000 -- \
                "$(realpath "$bin")/glidenfs" --cgroup $group 4294967296 1280 --recovery --attested
    ) </dev/null >"$w/out" 2>"$w/err" &
    server=$!
    for _ in $(seq 100); do grep -qx READY "$w/out" && break; sleep 0.2; done
    run "glidenfs $bin" "$ip:/v000" 20801 "$w/e/v000"
    [ $rc = 0 ] || tail -5 "$w/err"
    stop
done
if command -v exportfs >/dev/null && modprobe nfsd 2>/dev/null; then
    echo "$w/n *(rw,sync,fsid=0,no_root_squash,no_subtree_check,insecure)" >/etc/exports
    systemctl restart nfs-server && run nfsd "$ip:/" 2049 "$w/n"
fi
exit $rc
