#!/usr/bin/env bash
# The unit in deploy/ under a real systemd: `systemctl reload` upgrades the
# server while a client writes, systemd follows the new process and restarts
# that one when it is killed, an upgrade that cannot be leaves the old server
# serving, and a stop after an upgrade is clean. Root, on a machine to throw away.
#   usage: verify/service/upgrade.sh GLIDENFS IP
# GLIDENFS is a release build and IP an address of this machine, not loopback.
set -euo pipefail
binary=$1 ip=$2
here=$(cd "$(dirname "$0")/../.." && pwd)
[[ $(id -u) == 0 ]] || { echo "needs root" >&2; exit 2; }
volume=/srv/volumes/upgrade mounted=/mnt/upgrade image=/var/tmp/gnfs-upgrade.img

fail() { echo "FAIL $*"; journalctl -u glidenfs -n 30 --no-pager; exit 1; }
main_pid() { systemctl show -p MainPID --value glidenfs; }
until_ok() { for _ in $(seq 300); do "$@" 2>/dev/null && return; sleep 0.1; done; fail "timed out: $*"; }
writer=
clean() {
    [[ -z $writer ]] || kill "$writer" 2>/dev/null || true
    umount -f "$mounted" 2>/dev/null || true
    systemctl stop glidenfs 2>/dev/null || true
    umount "$volume" 2>/dev/null || true
    rm -f /etc/systemd/system/glidenfs.service "$image"
    systemctl daemon-reload
}
trap clean EXIT

install -m 755 "$binary" /usr/local/bin/glidenfs
install -m 644 "$here/deploy/glidenfs.service" /etc/systemd/system/glidenfs.service
systemctl daemon-reload
mkdir -p "$volume" "$mounted"
truncate -s 512M "$image" && mkfs.ext4 -q -F "$image" && mount -o loop "$image" "$volume"
mkdir -p "$volume/v000" "$volume/private"
chmod 700 "$volume" "$volume/private" && chmod 755 "$volume/v000"
head -c 32 /dev/urandom >"$volume/private/.glidenfs-key"
printf GNFSNEW1 >"$volume/private/.glidenfs-epoch"
chmod 600 "$volume/private/.glidenfs-key" "$volume/private/.glidenfs-epoch"
chown -R 4294967294:4294967294 "$volume/private"

systemctl start glidenfs || fail "start"
add=(glidenfs add --control /run/glidenfs.sock --ids 268435456 "$ip" 20493 "$volume" "$ip")
"${add[@]}" >/dev/null || fail "add"
until_ok mount -t nfs4 -o vers=4.1,port=20493,proto=tcp,sec=sys,hard "$ip:/v000" "$mounted"

# Every line it writes must be there once, in order, and no call may fail.
rm -f /run/upgrade.stop /run/upgrade.count
python3 -c '
import os, time
fd = os.open("'"$mounted"'/lines", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
n = 0
while not os.path.exists("/run/upgrade.stop"):
    os.write(fd, b"%d\n" % n); os.fsync(fd); n += 1
    time.sleep(0.005)
open("/run/upgrade.count", "w").write(str(n))
' &
writer=$!

for round in $(seq 5); do
    before=$(main_pid)
    systemctl reload glidenfs || fail "reload $round"
    after=$(main_pid)
    [[ $after != "$before" && $after != 0 ]] || fail "reload $round: MainPID $before then $after"
    until_ok test ! -d "/proc/$before"
    systemctl is-active -q glidenfs || fail "reload $round: not active"
    [[ $(systemctl show -p NRestarts --value glidenfs) == 0 ]] || fail "reload $round restarted the unit"
done
echo "PASS five reloads, MainPID follows"

# Another command line: the reload fails and nothing changes.
mkdir -p /run/systemd/system/glidenfs.service.d
printf '[Service]\nEnvironment="GNFS_ARGS=--control /run/glidenfs.sock --ids 268435456 --recovery --attested --memory 64"\n' \
    >/run/systemd/system/glidenfs.service.d/other.conf
systemctl daemon-reload
before=$(main_pid)
! systemctl reload glidenfs 2>/dev/null || fail "an upgrade with other arguments was taken"
[[ $(main_pid) == "$before" ]] || fail "refused upgrade moved MainPID"
systemctl is-active -q glidenfs || fail "refused upgrade stopped the unit"
rm -r /run/systemd/system/glidenfs.service.d && systemctl daemon-reload
echo "PASS a refused upgrade leaves the old server"

sleep 0.2
touch /run/upgrade.stop
wait "$writer" || fail "the client had a failed call"
writer=
count=$(cat /run/upgrade.count)
diff <(seq 0 $((count - 1))) "$mounted/lines" >/dev/null || fail "lines lost or repeated"
echo "PASS $count writes, none failed, lost or repeated"

before=$(main_pid)
umount "$mounted"
kill -KILL "$before"
until_ok bash -c "p=\$(systemctl show -p MainPID --value glidenfs); [[ \$p != 0 && \$p != $before ]] && systemctl is-active -q glidenfs"
echo "PASS the successor, killed, is started again"

# Stopped after an upgrade it closes its volume first, as before one. Whether
# systemd holds the successor for its own child is a race, hence the rounds.
for round in $(seq 20); do
    systemctl start glidenfs || fail "start, round $round"
    "${add[@]}" >/dev/null || fail "add, round $round"
    systemctl reload glidenfs || fail "reload before stop $round"
    systemctl stop glidenfs
    [[ $(systemctl show -p Result --value glidenfs) == success ]] || fail "stop $round after a reload was not clean"
done
echo "PASS 20 stops after a reload, all clean"
