#!/usr/bin/env bash
# Sourced by persistent.sh for the NFS acknowledgement path only.
# The parent owns the phase, volume and daemon PIDs.
# shellcheck disable=SC2034,SC2154
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
phase=first
start_minio
bucket -X PUT
start_glide
truncate -s 64M blank.img
mkfs.ext4 -q blank.img
timeout 30 qemu-img convert -n -f raw -O raw blank.img "$volume"
timeout 30 qemu-img compare -f raw -F raw blank.img "$volume"
kill -USR1 "$glide_pid"
for _ in {1..300}; do
    grep -q 'Drain complete' first/glide.log && break
    sleep 0.1
done
grep -q 'Drain complete' first/glide.log
echo READY
# Distinguish initial image transfer disconnects from the live QEMU link.
read -rt 90 command && [[ $command == arm ]] || exit 1
if [[ $mode == nfs-drained ]]; then
    # Drain the mounted, synchronized seed once before testing the ACK.
    offset=$(wc -l <first/glide.log)
    kill -USR1 "$glide_pid"
    for _ in {1..300}; do
        tail -n "+$((offset+1))" first/glide.log >first/seed-drain
        grep -q "Drain complete" first/seed-drain && break
        sleep 0.1
    done
    grep -q "Drain complete" first/seed-drain
fi
start=$(wc -l <first/glide.log)
echo ARMED
read -rt 60 command && [[ $command == crash ]] || exit 1
kill_glide
echo DEAD
tail -n "+$((start+1))" first/glide.log >first/after-arm
if grep -Ei 'disconnect|Draining export|Shutdown complete' first/after-arm >&2; then
    exit 1
fi
read -rt 30 command || exit 1
case "$command" in
    recover) ;;
    recover-spill)
        [[ ${GLIDENFS_SQLITE_REPLAY:-0} == 1 ]] || exit 1
        export GLIDENFS_SQLITE_REPLAY=spill
        ;;
    *) exit 1 ;;
esac
bucket >first.list.xml
phase=second
start_glide
readback
stop "$worker" "$glide_pid"
worker=
bucket >final.list.xml
stop "$store" "$store_pid"
store=

# Never let a broken primary superblock fall back to repair via a backup.
# Preserve the image. Let a fresh Linux guest recover a copy, then check offline.
magic=$(od -An -N2 -j1080 -tx1 second/read.img | tr -d '[:space:]')
if [[ $magic != 53ef ]]; then
    echo "Invalid primary ext4 magic $magic" >&2
    exit 43
fi
sha256sum -c hashes
bash "$source_dir/replay.sh"
sha256sum -c hashes
timeout 10 debugfs -R stats replay.img >superblock.log
grep -q '^Filesystem magic number:  *0xEF53' superblock.log
grep -q '^Filesystem state:  *clean$' superblock.log
if grep -Eq 'needs_recovery|orphan_present' superblock.log; then exit 1; fi
timeout 30 e2fsck -fn replay.img >fsck.log 2>&1
# e2fsck can exit zero even with discrepancies in free-space counters.
grep -q '^Pass 5: Checking group summary information$' fsck.log
grep -q '^replay.img: .* files .* blocks$' fsck.log
if grep -Ev '^(e2fsck [0-9]|Pass [1-5]: Checking |replay.img: [0-9]+/[0-9]+ files .* blocks$)' fsck.log >&2; then exit 1; fi
timeout 10 debugfs -R 'ls -p /d000' replay.img >entries
names=(data)
for marker in item moved; do
    if grep -q "/$marker/" entries; then names+=("$marker"); fi
done
for name in "${names[@]}"; do
    timeout 10 debugfs -R "cat /d000/$name" replay.img >"$name"
done
sha256sum replay.img entries "${names[@]}" >>hashes

# Keep the byte witness even on a separate operational failure. The driver
# reports both checks and fails the command if either one failed.
if grep -E 'Drain incomplete|Drain error|Failed to drain|ERROR' first/glide.log second/glide.log >&2 ||
    ! grep -qF 'cache drained and closed' second/glide.log ||
    ! grep -qF 'Shutdown complete' second/glide.log; then
    exit 42
fi
