#!/usr/bin/env bash
# A client refused for its source port, with a real Linux client: how long the
# mount takes to fail, what it says and how many TCP connections it opens.
# Root only, on a machine that is thrown away afterwards: it writes /srv and
# exports /srv/nfsd-secure from the kernel's server.
#
#   sudo bash verify/owners/port.sh BINDIR    BINDIR holds glidenfs (feature fixture)
#                                             and glidenfs-prepare
set -uo pipefail
bin=${1:?BINDIR}
[ "$(id -u)" = 0 ] || { echo "run as root on a throwaway machine"; exit 2; }
export PATH=$PATH:/usr/sbin:/sbin
failed=0
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
wait_for() { local i; for i in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
opens() { awk '$1=="Tcp:" && !head { for (i=2;i<=NF;i++) if ($i=="PassiveOpens") c=i; head=1; next } $1=="Tcp:" { print $c }' /proc/net/snmp; }
# mount(2) itself, as a launcher without mount.nfs calls it: PORT PATH.
cat >/tmp/mount2.py <<'PY'
import ctypes, os, sys
ip, port, path = sys.argv[1:]
options = f"vers=4.1,proto=tcp,port={port},sec=sys,hard,noresvport,addr={ip},clientaddr={ip}"
libc = ctypes.CDLL(None, use_errno=True)
if libc.mount(f"{ip}:{path}".encode(), b"/mnt/refused", b"nfs4", 0, options.encode()):
    sys.exit(f"mount(2): {os.strerror(ctypes.get_errno())}")
PY
# refused LEG CALL PORT PATH: one noresvport mount; sets $status, $seconds, $connections.
refused() {
    local before after start
    mkdir -p /mnt/refused
    before=$(opens); start=$(date +%s.%N)
    if [ "$2" = mount.nfs ]; then
        timeout 20 mount -t nfs4 -o "vers=4.1,port=$3,proto=tcp,sec=sys,noresvport" "$ip:$4" /mnt/refused >/tmp/mount.out 2>&1
    else
        timeout 60 python3 /tmp/mount2.py "$ip" "$3" "$4" >/tmp/mount.out 2>&1
    fi
    status=$?
    seconds=$(awk "BEGIN{printf \"%.2f\", $(date +%s.%N)-$start}")
    sleep 2; after=$(opens); connections=$((after - before))
    umount /mnt/refused 2>/dev/null
    echo "$1: mount status=$status seconds=$seconds connections=$connections: $(head -c 200 /tmp/mount.out)"
}

echo "== Linux nfsd, export option secure"
mkdir -p /srv/nfsd-secure && chmod 755 /srv/nfsd-secure
systemctl start nfs-server >/dev/null 2>&1
exportfs -o rw,fsid=0,no_subtree_check,secure '*:/srv/nfsd-secure'
command -v tshark >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tcpdump tshark) >/dev/null 2>&1
tcpdump -i any -s0 -U -w /tmp/nfsd.pcap port 2049 >/dev/null 2>&1 & dump=$!
sleep 1
refused nfsd mount.nfs 2049 /
refused nfsd "mount(2)" 2049 /
sleep 1; kill $dump; wait $dump 2>/dev/null
tshark -r /tmp/nfsd.pcap -Y rpc 2>&1 | sed 's/^/  /' | head -30
exportfs -u '*:/srv/nfsd-secure'

echo "== glidenfs, an owned export"
install -m755 "$bin/glidenfs" "$bin/glidenfs-prepare" /usr/local/bin/
sh "$(dirname "$0")/ext4root.sh" -u /srv/port
rm -rf /srv/port
sh "$(dirname "$0")/ext4root.sh" /srv/port/e || exit 1
mkdir -p /srv/port/e/v000 /srv/port/e/private
chmod 755 /srv /srv/port /srv/port/e/v000
chmod 700 /srv/port/e /srv/port/e/private
head -c 32 /dev/urandom >/srv/port/e/private/.glidenfs-key
printf GNFSNEW1 >/srv/port/e/private/.glidenfs-epoch
chmod 600 /srv/port/e/private/.glidenfs-key /srv/port/e/private/.glidenfs-epoch
chown -R 4294967294:4294967294 /srv/port/e/private
mkdir -p /sys/fs/cgroup/gnfs-port
/usr/local/bin/glidenfs-prepare --user 5000:5000 --cgroup /sys/fs/cgroup/gnfs-port --export "$ip" 20491 /srv/port/e "$ip" 288000000 -- \
    /usr/local/bin/glidenfs --recovery --attested </dev/null >/tmp/port.said 2>/tmp/port.err &
server=$!
trap 'kill $server 2>/dev/null' EXIT
wait_for grep -qx READY /tmp/port.said || { echo "FAIL start: $(cat /tmp/port.err)"; exit 1; }
for call in mount.nfs "mount(2)"; do
    refused glidenfs "$call" 20491 /v000
    [ $status != 0 ] && [ $status != 124 ] && [ "$connections" -le 1 ] || { echo "FAIL refused-mount-fails-at-once $call"; failed=1; }
done
grep -q 'unprivileged_source_ports_refused' /tmp/port.err || { echo "FAIL refusal-counted"; failed=1; }
sed 's/^/  server: /' /tmp/port.err | tail -12
mkdir -p /mnt/port
if timeout 60 mount -t nfs4 -o vers=4.1,port=20491,proto=tcp,sec=sys "$ip:/v000" /mnt/port && echo ok >/mnt/port/f; then
    echo "PASS privileged-client-mounts"; umount /mnt/port
else echo "FAIL privileged-client-mounts"; failed=1; fi
[ $failed = 0 ] && echo "PORT: ALL PASS" || echo "PORT: FAILED"
exit $failed
