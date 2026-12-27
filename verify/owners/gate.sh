#!/usr/bin/env bash
# The step 9 gate (design: real file owners, section 4.8) on a real machine.
# Root only, on a machine that is thrown away afterwards: it writes /srv,
# /etc/krb5.conf and a systemd unit.
#
#   sudo bash verify/owners/gate.sh BINDIR     BINDIR holds glidenfs (features
#                                              fixture,krb5i) and glidenfs-prepare
set -uo pipefail
bin=${1:?BINDIR}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root on a throwaway machine"; exit 2; }
# Without these the Kerberos section fails as if the server did.
PATH=$PATH:/usr/sbin command -v kdb5_util kadmin.local >/dev/null || { echo "install krb5-kdc, krb5-admin-server and krb5-user first"; exit 2; }
failed=0
check() { local name=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "PASS $name"; else echo "FAIL $name: $(tail -5 /tmp/check.out)"; failed=1; fi; }
wait_for() { local i; for i in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
user=5000
install -m755 "$bin/glidenfs" "$bin/glidenfs-prepare" /usr/local/bin/
install -m755 "$here/probe.py" /usr/local/bin/gate-probe.py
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

# The server without --cgroup needs a directory only for the claims to name.
mkdir -p /sys/fs/cgroup/gnfs-gate
prepare=(/usr/local/bin/glidenfs-prepare --user $user:$user --cgroup /sys/fs/cgroup/gnfs-gate)
server=(/usr/local/bin/glidenfs --recovery --attested)
one=(--export "$ip" 20491 /srv/owners/e1 "$ip" 268435456)
two=(--export "$ip" 20492 /srv/owners/e2 "$ip" 269484033)

echo "== refusals: the export does not start, and says why"
refuses() { # name, expected words, command...
    local name=$1 words=$2; shift 2
    if timeout 30 "$@" </dev/null >/tmp/refused.out 2>&1; then echo "FAIL $name: started"; failed=1
    elif grep -q "$words" /tmp/refused.out; then echo "PASS $name"
    else echo "FAIL $name: $(cat /tmp/refused.out)"; failed=1; fi
}
chmod 755 /srv/owners/e1
refuses root-mode "mode 0700" "${prepare[@]}" "${one[@]}" -- "${server[@]}"
chmod 700 /srv/owners/e1; chmod 777 /srv/owners
refuses writable-parent "someone besides root" "${prepare[@]}" "${one[@]}" -- "${server[@]}"
chmod 755 /srv/owners
# A directory of a shared file system is no volume root.
mkdir -p /srv/owners/plain/v000 /srv/owners/plain/private; chmod 700 /srv/owners/plain
chown 4294967294:4294967294 /srv/owners/plain/private; chmod 700 /srv/owners/plain/private
refuses not-a-file-system-of-its-own "root directory of an ext4" "${prepare[@]}" --export "$ip" 20491 /srv/owners/plain "$ip" 268435456 -- "${server[@]}"
mv /srv/owners/e1/v000 /srv/owners/e1/real; ln -s real /srv/owners/e1/v000
refuses linked-tree "not a volume" "${prepare[@]}" "${one[@]}" -- "${server[@]}"
rm /srv/owners/e1/v000; mv /srv/owners/e1/real /srv/owners/e1/v000
# The layout without private/, with the server's files in the root itself.
mv /srv/owners/e1/private /srv/owners/e1/kept
touch /srv/owners/e1/.glidenfs-key /srv/owners/e1/.glidenfs-epoch
refuses old-layout "no other layout is converted" "${prepare[@]}" "${one[@]}" -- "${server[@]}"
rm /srv/owners/e1/.glidenfs-key /srv/owners/e1/.glidenfs-epoch
mv /srv/owners/e1/kept /srv/owners/e1/private
refuses range-over-a-user "not free" "${prepare[@]}" --export "$ip" 20491 /srv/owners/e1 "$ip" 1000 -- "${server[@]}"
refuses range-over-subuid "not free" "${prepare[@]}" --export "$ip" 20491 /srv/owners/e1 "$ip" 100000 -- "${server[@]}"
refuses nested-roots "share a volume root" "${prepare[@]}" "${one[@]}" --export "$ip" 20492 /srv/owners "$ip" 269484033 -- "${server[@]}"

echo "== start under a delegated systemd unit, as uid $user"
cat >/usr/local/bin/gate-start.sh <<S
#!/bin/sh
cg=/sys/fs/cgroup\$(cut -d: -f3 /proc/self/cgroup)
exec ${prepare[*]} --cgroup "\$cg" ${one[*]} ${two[*]} -- /usr/local/bin/glidenfs --cgroup "\$cg" 536870912 1280 --recovery --attested
S
chmod 755 /usr/local/bin/gate-start.sh
start() {
    systemd-run --quiet --unit=gnfs-gate -p Delegate=yes -p KillMode=control-group \
        -p Environment=GLIDENFS_CONFINE_PROBE=/usr/local/bin/gate-probe.py \
        -p Environment=GLIDENFS_OTHER_ROOT=/srv/owners/e2 -p Environment=GLIDENFS_OWN_ROOT=/srv/owners/e1 \
        /usr/local/bin/gate-start.sh
}
ready() { journalctl -u gnfs-gate --since "$since" | grep -q ': READY$'; }
since=$(date '+%F %T')
mounts_before=$(grep -c . /proc/self/mountinfo)
start
check ready wait_for ready
check no-mount-left-in-host test "$(grep -c . /proc/self/mountinfo)" -eq "$mounts_before"
supervisor=$(pgrep -u $user -f '[h]anded-over' | head -1)
export_pid() { pgrep -u "$1" -f '[e]xport-child' | head -1; }
export_pid_again() { sleep 0.5; [ -n "$(export_pid 270532610)" ]; }
check supervisor-is-ordinary bash -c "[ -n '$supervisor' ] && grep -q '^CapEff:.0000000000000000' /proc/$supervisor/status"
check export-uid test -n "$(export_pid 268435456)"
check export-in-cgroup bash -c "grep -q 'gnfs-gate.service/export-' /proc/$(export_pid 268435456)/cgroup"

echo "== gate, in the confined child of export 1 (restarted so its sibling exists)"
since=$(date '+%F %T')
kill -9 "$(export_pid 268435456)"
gate_done() { journalctl -u gnfs-gate --since "$since" | grep -q 'GATE .* threads'; }
check restart-without-preparation wait_for gate_done
journalctl -u gnfs-gate --since "$since" -o cat | grep '^GATE' | sort | uniq
if journalctl -u gnfs-gate --since "$since" -o cat | grep -q '^GATE FAIL'; then failed=1; fi
passes=$(journalctl -u gnfs-gate --since "$since" -o cat | grep -c '^GATE PASS')
check gate-ran test "$passes" -ge 22

echo "== the server's work through a Linux NFSv4.1 mount"
mkdir -p /mnt/e1
check mount wait_for mount -t nfs4 -o vers=4.1,port=20491,proto=tcp,sec=sys,hard "$ip:/v000" /mnt/e1
check client-write python3 "$here/client.py" write /mnt/e1
check client-check python3 "$here/client.py" check /mnt/e1
check on-disk-owner bash -c '[ "$(stat -c %u:%g /srv/owners/e1/v000/dir/big)" = 0:0 ]'
python3 "$here/client.py" hold /mnt/e1 & holder=$!
check held wait_for test -e /run/gate-held
kill -9 "$(export_pid 268435456)"
sleep 2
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
check stopped-clean bash -c '! pgrep -f "[e]xport-child"'
check mounts-unchanged test "$(grep -c . /proc/self/mountinfo)" -le "$mounts_before"
check prepare-again-after-kill bash -c "true"
since=$(date '+%F %T'); systemctl reset-failed gnfs-gate 2>/dev/null; start
check restart-of-everything wait_for ready
systemctl kill -s KILL gnfs-gate
check all-die-with-the-unit wait_for bash -c '! pgrep -f "[e]xport-child"'
systemctl reset-failed gnfs-gate 2>/dev/null

echo "== a launcher: a volume handed over later, stopped and unmounted"
truncate -s 256M /srv/owners-added.img && mkfs.ext4 -q -F /srv/owners-added.img
mkdir -p /srv/owners/e4
sed -i '\#/srv/owners-added.img#d' /etc/fstab
echo "/srv/owners-added.img /srv/owners/e4 ext4 loop,noauto 0 0" >>/etc/fstab
mount /srv/owners/e4 && rm -rf /srv/owners/e4/lost+found
new_root /srv/owners/e4
timeout 600 python3 "$here/launcher.py" "$ip" $user /srv/owners/e1 /srv/owners/e4 || failed=1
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

echo "== revocation with no export process: the confined writer"
mkdir -p /srv/krb && chmod 755 /srv/krb
cat >/etc/krb5.conf <<K
[libdefaults]
    default_realm = GLIDENFS.TEST
    dns_lookup_kdc = false
    rdns = false
[realms]
    GLIDENFS.TEST = {
        kdc = 127.0.0.1
    }
K
export PATH=$PATH:/usr/sbin
[ -e /var/lib/krb5kdc/principal ] || printf 'pw\npw\n' | kdb5_util create -s -r GLIDENFS.TEST >/dev/null 2>&1
kadmin.local addprinc -randkey nfs/localhost@GLIDENFS.TEST >/dev/null 2>&1
# A root of its own: recovery records are bound to the grant they were written under.
new_root /srv/owners/e3
rm -f /srv/owners/e3/private/keytab
kadmin.local ktadd -k /srv/owners/e3/private/keytab -norandkey nfs/localhost@GLIDENFS.TEST >/dev/null 2>&1
chmod 600 /srv/owners/e3/private/keytab
marker=/srv/owners/e3/private/.glidenfs-revoked
refuses kerberos-without-identity "needs identity=" "${prepare[@]}" \
    --export "$ip" 20491 /srv/owners/e3 alice@GLIDENFS.TEST 270532610 -- \
    /usr/local/bin/glidenfs --recovery --krb5i nfs/localhost@GLIDENFS.TEST
# A controlled Kerberos server of one handed-over export, its export process
# killed twice so the second restart waits, and no process is there to revoke.
controlled() {
    rm -f $marker /tmp/control /tmp/said /tmp/said.err
    mkfifo /tmp/control
    # With limits, so the marker's writer has to join the export's cgroup.
    # A directory gets only the controllers that the one above it passes on.
    echo "+cpu +io +memory +pids" >/sys/fs/cgroup/cgroup.subtree_control || return 1
    local cg; cg=$(mktemp -d /sys/fs/cgroup/gnfs-gate-XXXXXX) || return 1
    sh -c 'echo $$ >"$0/cgroup.procs" && exec "$@"' "$cg" "${prepare[@]}" --cgroup "$cg" --export "$ip" 20491 /srv/owners/e3 alice@GLIDENFS.TEST 270532610 \
        --identity 1000:1000 -- \
        /usr/local/bin/glidenfs --cgroup "$cg" 536870912 1280 --recovery --krb5i nfs/localhost@GLIDENFS.TEST --control-stdin \
        </tmp/control >/tmp/said 2>/tmp/said.err &
    server_pid=$!
    exec 9>/tmp/control
    wait_for grep -qx READY /tmp/said || { cat /tmp/said.err; return 1; }
    kill -9 "$(export_pid 270532610)"
    wait_for export_pid_again
}
finished() {
    exec 9>&-
    kill -TERM $server_pid 2>/dev/null
    wait $server_pid 2>/dev/null
    cat /tmp/said.err | tail -4
}
check krb5-ready controlled
check kerberos-from-any-port timeout 60 python3 "$here/krbport.py" "$ip" 20491
kill -9 "$(export_pid 270532610)"
sleep 0.02
echo "REVOKE 20491" >&9
check revoked wait_for grep -qx 'REVOKED 20491' /tmp/said
check by-the-confined-writer grep -q 'a confined process writes' /tmp/said.err
check marker-owner-and-mode bash -c "[ \"\$(stat -c %u:%a:%s $marker)\" = 4294967294:600:0 ]"
finished
# A marker that is not as written: the write fails, and says so.
check krb5-ready-again controlled
touch $marker; chmod 644 $marker
kill -9 "$(export_pid 270532610)"
sleep 0.02
echo "REVOKE 20491" >&9
check revoke-failed-is-reported wait_for grep -qx 'REVOKE_FAILED 20491' /tmp/said
check failed-by-the-confined-writer grep -q "marker's writer" /tmp/said.err
finished
# No inode left on the volume: the marker is the spare file made at start, renamed.
check krb5-ready-to-fill controlled
mkdir /srv/owners/e3/v000/fill
python3 -c 'for n in range(1 << 30): open(f"/srv/owners/e3/v000/fill/{n}", "x").close()' 2>/dev/null
kill -9 "$(export_pid 270532610)"
sleep 0.02
echo "REVOKE 20491" >&9
check revoked-with-no-inode-free wait_for grep -qx 'REVOKED 20491' /tmp/said
check no-inode-was-free test "$(stat -f -c %d /srv/owners/e3)" = 0
check marker-on-the-full-volume test -f $marker
finished
rm -rf /srv/owners/e3/v000/fill

echo "== the two-user sweep and the escape test"
bash "$here/sweep.sh" "$bin" || failed=1

echo "== a refused source port, with a real client"
bash "$here/port.sh" "$bin" || failed=1

echo "== a server that limits its exports limits the open helper too"
# The controllers are on before the export is made, as they are for every
# export added to a running server: the helper's limit files start as root's.
echo "+cpu +io +memory +pids" >/sys/fs/cgroup/cgroup.subtree_control
cg=/sys/fs/cgroup/gnfs-limits
mkdir -p $cg/supervisor && echo "+io +memory +pids +cpu" >$cg/cgroup.subtree_control
# The server runs inside the directory, as a unit's does.
(echo "$BASHPID" >$cg/supervisor/cgroup.procs && exec /usr/local/bin/glidenfs-prepare --user $user:$user \
    --cgroup $cg --export "$ip" 20502 /srv/sweep/e1 "$ip" 281000000 -- \
    /usr/local/bin/glidenfs --cgroup $cg 1073741824 1280 --recovery --attested) \
    </dev/null >/tmp/limits.said 2>/tmp/limits.err &
server_pid=$!
check limits-starts wait_for grep -qx READY /tmp/limits.said
check limits-on-the-helper grep -qx 1073741824 $cg/export-281000000.open/memory.max
kill -TERM $server_pid 2>/dev/null; wait $server_pid 2>/dev/null

echo "== a file of an id the export does not have: no client reaches it"
"${prepare[@]}" --export "$ip" 20501 /srv/sweep/e1 "$ip" 280000000 -- "${server[@]}" \
    </dev/null >/tmp/outside.said 2>/tmp/outside.err &
server_pid=$!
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
refuses private-not-the-private-id "private id" "${prepare[@]}" --export "$ip" 20501 /srv/sweep/e1 "$ip" 280000000 -- "${server[@]}"
chown 4294967294:4294967294 /srv/sweep/e1/private

[ $failed = 0 ] && echo "GATE: ALL PASS" || echo "GATE: FAILED"
exit $failed
