#!/usr/bin/env bash
# Sourced by persistent.sh. Only a crash replay reuses the original disk.
# shellcheck disable=SC2154
inventory() {
    check_uploads "$1"
    python3 -B "$source_dir/objects.py" "$port" <<<"$token" >"$1.objects"
    if [[ -n ${adapter:-} ]]; then
        grep -c ' mutation ' first.adapter.log >"$1.mutations"
    fi
}
mount_event() {
    local line deadline=$((SECONDS + $2))
    while ((SECONDS < deadline)); do
        if read -rt 1 -u "$events" line; then
            [[ $line == "$1" ]] || return 1
            return 0
        fi
        kill -0 "$mount_pid" 2>/dev/null || break
    done
    echo "Missing mount controller event $1" >&2
    return 1
}
cut_storage() {
    local events offset
    # shellcheck disable=SC2034 # Compared by start_storage on replay.
    original_disk=$(disk_identity)
    mkfifo first/events first/replies
    exec {events}<>first/events {replies}<>first/replies
    "${mount_cmd[@]}" --crash-storage <&"$replies" 3>&"$events" &
    mount_pid=$!
    mount_event ARM 360
    check_link
    offset=$(wc -l <first/glide.log)
    echo ARMED >&"$replies"
    mount_event CUT 100
    signal_cut
    echo SIGNALLED >&"$replies"
    mount_event NFS_DEAD 35
    wait_cut
    save_cache
    tail -n "+$((offset+1))" first/glide.log >first/after-arm.log
    if grep -Eiq 'disconnect|draining export|shutdown|Received SIGUSR1' first/after-arm.log; then
        echo 'Disconnect or drain before the storage cut' >&2
        return 1
    fi
    if grep -Eq 'Drain incomplete|Drain error|Failed to drain|ERROR|glidefs::failloud|metadata store unreachable' first/glide.log; then
        echo 'Storage errors before the cut' >&2
        return 1
    fi
    if [[ $local_replay == 1 ]]; then
        stop_adapter
        inventory cut
        cmp seed.objects cut.objects
        if [[ -n ${adapter:-} ]]; then cmp seed.mutations cut.mutations; fi
        echo 'All seed objects unchanged at storage cut'
    fi
    phase=replay
    if [[ $local_replay == 1 ]]; then
        start_adapter
        if [[ -n ${adapter_pid:-} ]]; then adapter_control; fi
    fi
    start_storage
    if [[ $local_replay == 1 ]]; then
        sed -E 's/\x1B\[[0-9;]*[mK]//g' replay/serial.log >replay/startup.log
        grep -E 'device=fixture.*replaying WAL entries entries=[1-9]' replay/startup.log
        grep -E 'device=fixture.*dirty_blocks=[1-9][0-9]* .*recovery_warnings=0$' replay/startup.log
    fi
    echo REPLAYED >&"$replies"
    wait "$mount_pid"
    mount_pid=
    exec {events}>&- {replies}>&-
    sha256sum -c first/before.sha256
}
storage_cut=${GLIDENFS_CRASH_STORAGE:-0}
local_replay=${GLIDENFS_LOCAL_REPLAY:-0}
[[ $local_replay == 0 || ( $local_replay == 1 && $storage_cut == 1 ) ]] || exit 2
[[ $storage_cut == 0 || ( $storage_cut == 1 && ${GLIDENFS_CRASH_VM:-0} == 1 ) ]] || exit 2
phase=first
start_minio
bucket -X PUT
if [[ -n ${adapter_pid:-} ]]; then adapter_control; fi
start_storage
truncate -s 64M blank.img
mkfs.ext4 -q blank.img
timeout 90 qemu-img convert -n -f raw -O raw blank.img "$volume"
timeout 60 qemu-img compare -f raw -F raw blank.img "$volume"
if [[ $local_replay == 1 ]]; then
    wait_seed
    inventory seed
fi
if [[ ${GLIDENFS_IDLE_PROBE:-0} == 1 ]]; then
    echo 'Waiting 55s after image seeding to exercise idle HTTP connections'
    sleep 55
fi
options=()
if [[ ${GLIDENFS_SIGNED_RESTART:-0} == 1 ]]; then options+=(--krb5i); fi
if [[ ${GLIDENFS_CRASH_VM:-0} == 1 ]]; then options+=(--crash-vm); fi
if [[ ${GLIDENFS_DIAGNOSE_IO:-0} == 1 ]]; then options+=(--diagnose-io); fi
mount_cmd=(python3 -B "$source_dir/../restart_mount.py" "$candidate" --probe "$probe" --direct --persistent "$socket" "${options[@]}")
if [[ $storage_cut == 1 ]]; then
    cut_storage
else
    "${mount_cmd[@]}"
fi
read_phase=$phase
readback
finish_storage

phase=second
start_minio
if [[ -n ${adapter_pid:-} ]]; then adapter_control; fi
start_storage
readback
finish_storage

cmp "$read_phase/read.img" second/read.img
[[ $(stat -c %s second/read.img) == 67108864 ]]
check_ext4 second/read.img
debugfs -R 'cat /export/v000/d000/shared/first' second/read.img >second/observed
{
    if [[ $storage_cut == 1 ]]; then printf 'client A recovery\nclient A cutproof\n'; fi
    printf 'client B locked replacement\n'
} | cmp - second/observed
if [[ $storage_cut == 1 ]]; then
    if [[ $local_replay == 1 ]]; then [[ -s cut.objects ]]; fi
    python3 -B "$source_dir/barrier.py"
fi
echo 'PASS complete 64 MiB image and handed-off file after independent fresh-cache restart'
