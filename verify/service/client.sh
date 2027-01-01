#!/usr/bin/env bash
# The client's unit in deploy/ under a real systemd: `systemctl restart` is an
# upgrade that a writing program sees only as a pause, a stop leaves the mounts
# and loses nothing, and at a shutdown they are unmounted while the client still
# runs. Root, on a machine to throw away.
#   usage: verify/service/client.sh GLIDENFS GLIDENFS-CLIENT IP
# The binaries are release builds and IP an address of this machine, not
# loopback. Where the machine has no VMClock page one is written, and removed.
set -euo pipefail
server=$1 client=$2 ip=$3
here=$(cd "$(dirname "$0")/../.." && pwd)
[[ $(id -u) == 0 ]] || { echo "needs root" >&2; exit 2; }
volume=/srv/volumes/client mounted=/mnt/client ring=/var/lib/gnfs-client-ring
image=/var/tmp/gnfs-client.img port=20494
socket=/run/glidenfs-client.sock

fail() { echo "FAIL $*"; journalctl -u glidenfs-client -u glidenfs -n 40 --no-pager; exit 1; }
# By the mount table: a call on a mount with no client waits.
listed() { grep -q " $mounted " /proc/self/mountinfo; }
writer= vmclock=
clean() {
    [[ -z $writer ]] || kill "$writer" 2>/dev/null || true
    systemctl start glidenfs-client 2>/dev/null || true
    umount "$mounted" 2>/dev/null || umount -l "$mounted" 2>/dev/null || true
    sleep 1
    systemctl stop glidenfs-client glidenfs 2>/dev/null || true
    systemctl clean --what=fdstore glidenfs-client 2>/dev/null || true
    systemctl disable --quiet glidenfs-client 2>/dev/null || true
    umount "$volume" 2>/dev/null || true
    rm -rf /etc/systemd/system/glidenfs{,-client}.service /etc/systemd/system/glidenfs{,-client}.service.d /var/tmp/gnfs-stopping \
        "$image" "$ring" /run/client.stop /run/client.count
    [[ -z $vmclock ]] || rm -f /dev/vmclock0
    systemctl daemon-reload
}
trap clean EXIT

if [[ ! -e /dev/vmclock0 ]]; then
    # `struct vmclock_abi`: magic, size, version 1, and a generation counter.
    python3 -c '
import struct
page = bytearray(4096)
struct.pack_into("<IIH", page, 0, 0x4b4c4356, 4096, 1)
struct.pack_into("<Q", page, 24, 1 << 8)
open("/dev/vmclock0", "wb").write(page)'
    vmclock=1
fi
install -m 755 "$server" /usr/local/bin/glidenfs
install -m 755 "$client" /usr/local/bin/glidenfs-client
install -m 644 "$here/deploy/glidenfs.service" "$here/deploy/glidenfs-client.service" /etc/systemd/system/
mkdir -p /etc/systemd/system/glidenfs.service.d
printf '[Service]\nEnvironment="GNFS_ARGS=--control /run/glidenfs.sock --ids 268435456 --recovery --attested --owners"\n' \
    >/etc/systemd/system/glidenfs.service.d/owners.conf
systemctl daemon-reload
mkdir -p "$volume" "$mounted" "$ring"
truncate -s 2G "$image" && mkfs.ext4 -q -F "$image" && mount -o loop "$image" "$volume"
mkdir -p "$volume/v000" "$volume/private"
chmod 700 "$volume" "$volume/private" && chmod 755 "$volume/v000"
head -c 32 /dev/urandom >"$volume/private/.glidenfs-key"
printf GNFSNEW1 >"$volume/private/.glidenfs-epoch"
chmod 600 "$volume/private/.glidenfs-key" "$volume/private/.glidenfs-epoch"
chown -R 4294967294:4294967294 "$volume/private"

systemctl start glidenfs || fail "server start"
glidenfs add --control /run/glidenfs.sock --ids 268435456 "$ip" $port "$volume" "$ip" >/dev/null || fail "add volume"
# Enabled, as installed: systemd drops the store of a unit nothing refers to.
systemctl enable --quiet glidenfs-client || fail "enable"
systemctl start glidenfs-client || fail "client start"
glidenfs-client add $socket "$mounted" "$ip:$port" v000 "$ring" || fail "add mount"
mkdir "$mounted/work"
! journalctl -u glidenfs-client -b | tail -20 | grep 'no folder is borrowed' || fail "no lending"

# The ms a restart takes, until the mount answers again.
restart() {
    local from=$(date +%s%N)
    systemctl restart glidenfs-client || fail "restart"
    touch "$mounted/work/probe" || fail "no answer after a restart"
    echo $(((($(date +%s%N) - from)) / 1000000))
}
times=()
for _ in $(seq 30); do ms=$(restart) || { echo "$ms"; exit 1; }; times+=("$ms"); done
printf '%s\n' "${times[@]}" | sort -n |
    awk '{a[NR]=$1} END {print "30 restarts with nothing to send: median " a[15] " ms, p95 " a[29] " ms"}'

# Every line it writes must be there once, in order, and no call may fail. It
# holds one file open over the restarts and fsyncs now and then.
rm -f /run/client.stop /run/client.count
python3 -c '
import os, time
fd = os.open("'"$mounted"'/work/lines", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
n = 0
while not os.path.exists("/run/client.stop"):
    os.write(fd, b"%d\n" % n)
    if n % 20 == 0: os.fsync(fd)
    n += 1
    time.sleep(0.005)
os.close(fd)
open("/run/client.count", "w").write(str(n))
' &
writer=$!
sleep 1
for _ in $(seq 5); do ms=$(restart) || { echo "$ms"; exit 1; }; sleep 1; done
touch /run/client.stop
wait "$writer" || fail "the writing program had a failed call"
writer=
count=$(cat /run/client.count)
diff <(seq 0 $((count - 1))) "$mounted/work/lines" >/dev/null || fail "lines lost or repeated"
echo "PASS five restarts under a writing program: $count writes, none failed, lost or repeated"

# A stop: the log is sent, the mount stays, and a call waits for the next start.
for i in $(seq 200); do echo "$i" >"$mounted/work/stop-$i"; done
systemctl stop glidenfs-client
[[ $(systemctl show -p Result --value glidenfs-client) == success ]] || fail "the stop was not clean"
for i in $(seq 200); do
    [[ $(cat "$volume/v000/work/stop-$i") == "$i" ]] || fail "stop-$i is not at the server after the stop"
done
listed || fail "the stop unmounted"
echo waited >"$mounted/work/late" &
late=$!
sleep 2
kill -0 $late 2>/dev/null || fail "a call was answered with no client"
systemctl start glidenfs-client || fail "start after a stop"
wait $late || fail "the call that waited failed"
echo "PASS a stop sends the log and leaves the mount"

# A shutdown, as the unit sees it: `systemctl` says the system is stopping.
mkdir -p /var/tmp/gnfs-stopping /etc/systemd/system/glidenfs-client.service.d
printf '#!/bin/sh\necho stopping\n' >/var/tmp/gnfs-stopping/systemctl
chmod 755 /var/tmp/gnfs-stopping/systemctl
printf '[Service]\nEnvironment=PATH=/var/tmp/gnfs-stopping:/usr/sbin:/usr/bin:/sbin:/bin\n' \
    >/etc/systemd/system/glidenfs-client.service.d/stopping.conf
systemctl daemon-reload
for i in $(seq 200); do echo "$i" >"$mounted/work/down-$i"; done
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl stop glidenfs-client
[[ $(systemctl show -p Result --value glidenfs-client) == success ]] || fail "the shutdown stop was not clean"
! listed || fail "still mounted after a shutdown's stop"
for i in $(seq 200); do
    [[ $(cat "$volume/v000/work/down-$i") == "$i" ]] || fail "down-$i is not at the server"
done
! journalctl -u glidenfs-client --since "$since" | grep -E 'unfinished|without a goodbye' || fail "no goodbye"
rm -r /var/tmp/gnfs-stopping /etc/systemd/system/glidenfs-client.service.d
systemctl daemon-reload
echo "PASS at a shutdown the mount goes first, with its goodbye"
