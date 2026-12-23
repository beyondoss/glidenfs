#!/usr/bin/env bash
# Sourced by persistent.sh for the NFS acknowledgement path only.
# The parent owns the phase, volume and daemon PIDs.
# shellcheck disable=SC2034,SC2154
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
phase=first
start_minio
bucket -X PUT
if [[ $storage_vm == 1 ]]; then
    if [[ -n ${adapter_pid:-} ]]; then adapter_control; fi
    start_storage
    original_disk=$(disk_identity)
else
    start_glide
fi
truncate -s 64M blank.img
mkfs.ext4 -q blank.img
timeout 30 qemu-img convert -n -f raw -O raw blank.img "$volume"
timeout 30 qemu-img compare -f raw -F raw blank.img "$volume"
drain_seed() {
    if [[ $storage_vm == 1 ]]; then
        echo drain >&"$input"
        expect_guest DRAINED
    else
        local offset
        offset=$(wc -l <first/glide.log)
        kill -USR1 "$glide_pid"
        for _ in {1..300}; do
            tail -n "+$((offset+1))" first/glide.log >first/seed-drain
            grep -q "Drain complete" first/seed-drain && break
            sleep 0.1
        done
        grep -q "Drain complete" first/seed-drain
    fi
}
if [[ $storage_vm == 1 ]]; then wait_seed; fi
drain_seed
echo READY
# Distinguish initial image transfer disconnects from the live QEMU link.
arm_timeout=90
if [[ ${GLIDENFS_RECLAIM:-0} == 1 ]]; then arm_timeout=150; fi
read -rt "$arm_timeout" command && [[ $command == arm ]] || exit 1
if [[ $mode == nfs-writeback ]]; then
    read -rt 15 command && [[ $command =~ ^writeback\ [1-9][0-9]{0,7}$ ]] || exit 1
    echo "$command" >&"$input"
    expect_guest WRITEBACK_ARMED
fi
if [[ $mode == nfs-drained ]]; then
    # Drain the mounted, synchronized seed once before testing the ACK.
    drain_seed
fi
if [[ $storage_vm == 1 ]]; then check_link; fi
start=$(wc -l <first/glide.log)
echo ARMED
read -rt 60 command || exit 1
if [[ $command == hold && $storage_vm == 1 ]]; then
    cache_counters
    hold_storage
    read -rt 8 command && [[ $command == resume ]] || exit 1
    resume_storage
    read -rt 30 command || exit 1
fi
if [[ $mode == nfs-writeback && $command == restore ]]; then
    echo restore >&"$input"
    expect_guest WRITEBACK_RESTORED
    echo RESTORED_MAPPING
    read -rt 30 command || exit 1
fi
# Only sample the cache on failure. Keep successful replies adjacent to the cut.
if [[ $command == diagnose && $storage_vm == 1 ]]; then
    cache_counters
    echo DIAGNOSED
    read -rt 5 command || exit 1
    exit 1
fi
[[ $command == crash ]] || exit 1
if [[ $storage_vm == 1 ]]; then
    signal_cut
    wait_cut
else
    kill_glide
fi
echo DEAD
tail -n "+$((start+1))" first/glide.log >first/after-arm
if grep -Ei 'disconnect|Draining export|Shutdown complete' first/after-arm >&2; then
    exit 1
fi
read -rt 30 command || exit 1
reclaim=0
case "$command" in
    recover) ;;
    recover-reclaim)
        [[ $storage_vm == 1 && $mode == nfs ]] || exit 1
        reclaim=1
        ;;
    recover-journal) [[ $storage_vm == 1 && $mode == nfs ]] || exit 1 ;;
    recover-spill)
        [[ ${GLIDENFS_SQLITE_REPLAY:-0} == 1 ]] || exit 1
        export GLIDENFS_SQLITE_REPLAY=spill
        ;;
    *) exit 1 ;;
esac
if [[ $storage_vm == 1 ]]; then
    save_cache
    if [[ $command == recover-journal ]]; then
        phase=journal
        start_storage
        signal_cut
        wait_cut
        echo JOURNAL_INTERRUPTED
    fi
    phase=replay
    start_storage
    readback
    # The offline journal witness expects this path. One image, two names.
    mkdir second
    ln replay/read.img second/read.img
    sha256sum -c first/before.sha256
else
    bucket >first.list.xml
    phase=second
    start_glide
    readback
    stop "$worker" "$glide_pid"
    worker=
    bucket >final.list.xml
    stop "$store" "$store_pid"
    store=
fi

# Never let a broken primary superblock fall back to repair via a backup.
# Preserve the image. Let a fresh Linux guest recover a copy, then check offline.
magic=$(od -An -N2 -j1080 -tx1 second/read.img | tr -d '[:space:]')
if [[ $magic != 53ef ]]; then
    echo "Invalid primary ext4 magic $magic" >&2
    exit 43
fi
sha256sum -c hashes
if [[ $mode == nfs-writeback ]]; then
    # An aborted journal is evidence here. Never treat it as clean recovery.
    code=0
    bash "$source_dir/replay.sh" nfs-writeback || code=$?
    [[ $code == 44 ]] || exit 1
    python3 -B "$source_dir/../duvet/cache_recovery.py" journal.log
    echo "JOURNAL_IO_ERROR"
else
    bash "$source_dir/replay.sh"
fi
sha256sum -c hashes
check_ext4 replay.img
# A confined server's volume root is the disk's, with its tree at v000; the
# Linux reference and the storage clients keep their tree at the disk's root.
tree=/d000
if timeout 10 debugfs -R 'ls -p /' replay.img | grep -q '/v000/'; then tree=/v000/d000; fi
timeout 10 debugfs -R "ls -p $tree" replay.img >entries
names=(data)
for marker in item moved; do
    if grep -q "/$marker/" entries; then names+=("$marker"); fi
done
for name in "${names[@]}"; do
    # Bound offline extraction like the preceding filesystem check.
    timeout 30 debugfs -R "cat $tree/$name" replay.img >"$name"
done
sha256sum replay.img entries "${names[@]}" >>hashes

if [[ $reclaim == 1 ]]; then
    # Capture the independent image before any client can repair lost bytes.
    # Only now let the second NFS guest mount the original export.
    echo REPLAYED
    read -rt 150 command && [[ $command == restored ]] || exit 1
    timeout 30 qemu-img convert -f raw -O raw "$volume" restored.img
    sha256sum restored.img >restored.sha256
    mkdir restored
    (cd restored && check_ext4 ../restored.img)
    sha256sum -c restored.sha256
    sha256sum -c hashes
    echo RESTORED
fi

# Keep the byte witness even on a separate operational failure. The driver
# reports both checks and fails the command if either one failed.
if [[ $storage_vm == 1 ]]; then
    set -E
    trap 'exit 42' ERR
    finish_storage
    # Reclaim preallocated zeroes only after verified shutdown.
    sha256sum "$disk" >replay/closed.sha256
    fallocate --dig-holes "$disk"
    sha256sum -c replay/closed.sha256
    trap - ERR
elif grep -E 'Drain incomplete|Drain error|Failed to drain|ERROR' first/glide.log second/glide.log >&2 ||
    ! grep -qF 'cache drained and closed' second/glide.log ||
    ! grep -qF 'Shutdown complete' second/glide.log; then
    exit 42
fi
