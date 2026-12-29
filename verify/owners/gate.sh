#!/usr/bin/env bash
# The step 9 gate (design: real file owners, section 4.8) on a real machine.
# Root only, on a machine that is thrown away afterwards: it writes /srv and a
# systemd unit.
#
#   sudo bash verify/owners/gate.sh BINDIR     BINDIR holds glidenfs (features
#                                              fixture)
set -uo pipefail
bin=${1:?BINDIR}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root on a throwaway machine"; exit 2; }
export PATH=$PATH:/usr/sbin
failed=0
check() { local name=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "PASS $name"; else echo "FAIL $name: $(tail -5 /tmp/check.out)"; failed=1; fi; }
wait_for() { local i; for i in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
ids=268435456
install -m755 "$bin/glidenfs" /usr/local/bin/
install -m755 "$here/serve.sh" /usr/local/bin/gnfs-serve.sh
sh "$here/ext4root.sh" -u /srv/owners
rm -rf /srv/owners /run/gate-held /run/gate-restarted /var/lib/glidenfs
new_root() {
    local root=$1
    sh "$here/ext4root.sh" "$root" || exit 1
    mkdir -p "$root/v000" "$root/private"
    chmod 700 "$root" "$root/private"
    chmod 755 /srv /srv/owners "$root/v000"
    head -c 32 /dev/urandom >"$root/private/.glidenfs-key"
    printf GNFSNEW1 >"$root/private/.glidenfs-epoch"
    chmod 600 "$root/private/.glidenfs-key" "$root/private/.glidenfs-epoch"
    chown -R 4294967294:4294967294 "$root/private"
}
new_root /srv/owners/e1
new_root /srv/owners/e2
echo secret >/srv/owners/e2/v000/secret

glidenfs=/usr/local/bin/glidenfs
sock=/run/gnfs-gate.sock
one="$ip 20491 /srv/owners/e1 $ip"
two="$ip 20492 /srv/owners/e2 $ip"
serve=(/usr/local/bin/gnfs-serve.sh $glidenfs $sock $ids --recovery --attested --)
# serve_volumes NAME VOLUME...: in the background, its pid in $server_pid.
serve_volumes() {
    local name=$1; shift
    "${serve[@]}" "$@" </dev/null >/tmp/$name.said 2>/tmp/$name.err &
    server_pid=$!
}

echo "== refusals: the volume is not added, and add says why"
refuses() { # name, expected words, ADD words... (IDS=base for another window)
    local name=$1 words=$2; shift 2
    if timeout 30 $glidenfs add --control $sock --ids "${IDS:-$ids}" "$@" </dev/null >/tmp/refused.out 2>&1; then echo "FAIL $name: added"; failed=1
    elif grep -q "$words" /tmp/refused.out; then echo "PASS $name"
    else echo "FAIL $name: $(cat /tmp/refused.out)"; failed=1; fi
}
serve_volumes refusals
check refusals-server wait_for grep -qx READY /tmp/refusals.said
chmod 755 /srv/owners/e1
refuses root-mode "mode 0700" $one
chmod 700 /srv/owners/e1; chmod 777 /srv/owners
refuses writable-parent "someone besides root" $one
chmod 755 /srv/owners
# A directory of a shared file system is no volume root.
mkdir -p /srv/owners/plain/v000 /srv/owners/plain/private; chmod 700 /srv/owners/plain
chown 4294967294:4294967294 /srv/owners/plain/private; chmod 700 /srv/owners/plain/private
refuses not-a-file-system-of-its-own "root directory of an ext4" "$ip" 20491 /srv/owners/plain "$ip"
mv /srv/owners/e1/v000 /srv/owners/e1/real; ln -s real /srv/owners/e1/v000
refuses linked-tree "not a volume" $one
rm /srv/owners/e1/v000; mv /srv/owners/e1/real /srv/owners/e1/v000
# The layout without private/, with the server's files in the root itself.
mv /srv/owners/e1/private /srv/owners/e1/kept
touch /srv/owners/e1/.glidenfs-key /srv/owners/e1/.glidenfs-epoch
refuses old-layout "no other layout is converted" $one
rm /srv/owners/e1/.glidenfs-key /srv/owners/e1/.glidenfs-epoch
mv /srv/owners/e1/kept /srv/owners/e1/private
useradd -M -u 400000005 gnfs-gate-range || exit 1
IDS=400000000 refuses range-over-a-user "not free" $one
userdel gnfs-gate-range
IDS=100000 refuses range-over-subuid "not free" $one
check first-volume-added $glidenfs add --control $sock --ids $ids $one
refuses shared-root "REFUSED ADD $ip 20492 exists" "$ip" 20492 /srv/owners/e1 "$ip"
kill -TERM $server_pid; wait $server_pid 2>/dev/null

echo "== start under a systemd unit"
start() {
    systemd-run --quiet --unit=gnfs-gate -p KillMode=control-group "${serve[@]}" "$one" "$two"
}
ready() { journalctl -u gnfs-gate --since "$since" | grep -q ': READY$'; }
# The unit's server, killed, and a new unit that adds the volumes again.
restart() {
    systemctl kill -s KILL gnfs-gate
    wait_for bash -c '! systemctl is-active -q gnfs-gate'
    systemctl reset-failed gnfs-gate 2>/dev/null
    since=$(date '+%F %T'); start
}
since=$(date '+%F %T')
mounts_before=$(grep -c . /proc/self/mountinfo)
start
check ready wait_for ready
check no-mount-left-in-host test "$(grep -c . /proc/self/mountinfo)" -eq "$mounts_before"

echo "== the server's work through a Linux NFSv4.1 mount"
mkdir -p /mnt/e1
check mount wait_for mount -t nfs4 -o vers=4.1,port=20491,proto=tcp,sec=sys,hard "$ip:/v000" /mnt/e1
check client-write python3 "$here/client.py" write /mnt/e1
check client-check python3 "$here/client.py" check /mnt/e1
check on-disk-owner bash -c '[ "$(stat -c %u:%g /srv/owners/e1/v000/dir/big)" = 0:0 ]'
python3 "$here/client.py" hold /mnt/e1 & holder=$!
check held wait_for test -e /run/gate-held
restart
check restarted-for-reclaim wait_for ready
touch /run/gate-restarted
check reclaim-across-restart timeout 200 tail --pid=$holder -f /dev/null
wait $holder || { echo "FAIL held-file"; failed=1; }
echo 3 >/proc/sys/vm/drop_caches
check client-check-after-restart python3 "$here/client.py" check /mnt/e1
mkdir -p /mnt/noac /srv/owners/e1/v000/outer/inner
echo inside >/srv/owners/e1/v000/outer/file
mount -t nfs4 -o vers=4.1,port=20491,proto=tcp,sec=sys,hard,noac,nosharecache "$ip:/v000" /mnt/noac
check moved-out-is-stale timeout 60 python3 "$here/client.py" moved /mnt/noac /srv/owners/e1
check deep-inside-and-moved-out timeout 120 python3 "$here/client.py" deep /mnt/noac /srv/owners/e1
umount /mnt/noac
check private-not-served bash -c '! ls -A /mnt/e1 | grep -q glidenfs'
umount /mnt/e1
systemctl stop gnfs-gate
check stopped-clean bash -c '! pgrep -f "[c]ontrol /run/gnfs-gate.sock"'
check mounts-unchanged test "$(grep -c . /proc/self/mountinfo)" -le "$mounts_before"
since=$(date '+%F %T'); systemctl reset-failed gnfs-gate 2>/dev/null; start
check restart-of-everything wait_for ready
systemctl kill -s KILL gnfs-gate
check all-die-with-the-unit wait_for bash -c '! pgrep -f "[c]ontrol /run/gnfs-gate.sock"'
systemctl reset-failed gnfs-gate 2>/dev/null

echo "== a launcher: a volume added later, stopped and unmounted"
truncate -s 256M /srv/owners-added.img && mkfs.ext4 -q -F /srv/owners-added.img
mkdir -p /srv/owners/e4
sed -i '\#/srv/owners-added.img#d' /etc/fstab
echo "/srv/owners-added.img /srv/owners/e4 ext4 loop,noauto 0 0" >>/etc/fstab
mount /srv/owners/e4 && rm -rf /srv/owners/e4/lost+found
new_root /srv/owners/e4
timeout 600 python3 "$here/launcher.py" "$ip" /srv/owners/e1 /srv/owners/e4 || failed=1
umount /srv/owners/e4
sed -i '\#/srv/owners-added.img#d' /etc/fstab

echo "== a volume its clients filled: no block left, then no inode left"
for kind in blocks inodes; do
    timeout 900 python3 "$here/full.py" "$kind" || failed=1
    timeout 900 python3 "$here/full.py" "$kind" --owner || failed=1
done
# What a grant lets its holder answer alone is what the server then takes,
# however its clients filled the volume; and after a writer that went around
# the server, whoever waits still goes on.
for case in "blocks own" "blocks other" "blocks folders" "blocks two" "inodes own" "blocks outside"; do
    timeout 900 python3 "$here/full.py" ${case% *} --room ${case#* } || failed=1
done

echo "== the two-user sweep and the escape test"
bash "$here/sweep.sh" "$bin" || failed=1

echo "== a refused source port, with a real client"
bash "$here/port.sh" "$bin" || failed=1

echo "== a file of an id the export does not have: no client reaches it"
serve_volumes outside "$ip 20501 /srv/sweep/e1 $ip"
check outside-starts wait_for grep -qx READY /tmp/outside.said
mkdir -p /mnt/outside
check outside-mount wait_for mount -t nfs4 -o vers=4.1,port=20501,proto=tcp,sec=sys,hard,noac,lookupcache=none "$ip:/v000" /mnt/outside
refused_entry() { # the file is refused, and the server says why
    { stat /mnt/outside/outside 2>&1 || true; } | grep -q 'Permission denied' && grep -q "outside the export's ids" /tmp/outside.err
}
touch /srv/sweep/e1/v000/outside && chown 5000000:0 /srv/sweep/e1/v000/outside
check outside-owner-refused refused_entry
chown 0:5000000 /srv/sweep/e1/v000/outside
check outside-group-refused refused_entry
chown 4294967294:0 /srv/sweep/e1/v000/outside
check private-id-in-the-tree-refused refused_entry
check outside-still-listed bash -c 'ls /mnt/outside | grep -qx outside'
umount /mnt/outside
kill -TERM $server_pid 2>/dev/null; wait $server_pid 2>/dev/null
rm /srv/sweep/e1/v000/outside
chown 0:0 /srv/sweep/e1/private
serve_volumes private
check private-server wait_for grep -qx READY /tmp/private.said
refuses private-not-the-private-id "private id" "$ip" 20501 /srv/sweep/e1 "$ip"
kill -TERM $server_pid; wait $server_pid 2>/dev/null
chown 4294967294:4294967294 /srv/sweep/e1/private

[ $failed = 0 ] && echo "GATE: ALL PASS" || echo "GATE: FAILED"
exit $failed
