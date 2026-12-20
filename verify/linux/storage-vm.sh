#!/usr/bin/env bash
# Sourced by persistent.sh. Only a crash replay reuses the original disk.
# shellcheck disable=SC2154
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# Only the first cache VM is ever held. A stopped QEMU cannot handle TERM.
owned_cache_vm() {
    [[ $phase == first && $vm =~ ^[0-9]+$ && /proc/$vm/exe -ef /usr/bin/qemu-system-x86_64 ]] &&
        grep -Eq "^PPid:[[:space:]]+$guest_pid$" "/proc/$vm/status"
}
stop_fixture() {
    if [[ -n ${mount_pid:-} ]]; then
        kill -TERM "$mount_pid" 2>/dev/null || true
        for _ in {1..550}; do
            kill -0 "$mount_pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$mount_pid" 2>/dev/null || true
        wait "$mount_pid" 2>/dev/null || true
    fi
    if [[ -n ${guest_pid:-} ]]; then
        kill -TERM "$guest_pid" 2>/dev/null || true
        wait "$guest_pid" 2>/dev/null || true
    fi
    cleanup
}
trap stop_fixture EXIT
expect_guest() {
    local line deadline=$((SECONDS + 120))
    while ((SECONDS < deadline)) && IFS= read -r -t "$((deadline - SECONDS))" -u "$output" line; do
        line=${line%$'\r'}
        printf '%s\n' "$line" >>"$phase/serial.log"
        if [[ $line == "$1" ]]; then
            echo "$phase $line"
            return 0
        fi
    done
    echo "$phase did not reach $1" >&2
    return 1
}
check_disk() {
    local size blocks
    size=$(stat -c %s "$disk")
    blocks=$(stat -c %b "$disk")
    echo "$phase cache bytes $size allocated $((blocks * 512))"
    (( size == 512 * 1024 * 1024 && blocks * 512 >= size ))
}
start_storage() {
    mkdir "$phase"
    if [[ $phase == replay || $phase == journal ]]; then
        [[ $disk == "$tmp/first/cache.img" && $(disk_identity) == "$original_disk" ]]
    else
        disk=$tmp/$phase/cache.img
        fallocate -l 512M "$disk"
        mkfs.ext4 -q -E nodiscard "$disk"
    fi
    check_disk
    nbd_port=$(shuf -i 24000-29999 -n1)
    local -a extra=()
    if [[ $phase == first && $mode == nfs-writeback ]]; then
        extra=(writeback)
    fi
    coproc CACHE {
        exec env -i PATH="$PATH" GLIDENFS_TEST_TOKEN="$token" setpriv --pdeathsig TERM bash "$source_dir/cache-guest.sh" \
            "$glide" "$disk" "${endpoint##*:}" "$nbd_port" "$phase" "${GLIDENFS_STALE_WAL_PID:-0}" "${extra[@]}"
    }
    guest_pid=$CACHE_PID
    input=${CACHE[1]}
    output=${CACHE[0]}
    if [[ $phase == journal ]]; then
        expect_guest JOURNAL_READY
    else
        expect_guest READY
    fi
    if [[ $phase == replay && ${GLIDENFS_STALE_WAL_PID:-0} == 1 ]]; then
        grep -Eq '^CACHE unrelated PID [0-9]+ alive through recovery$' "$phase/serial.log"
    fi
    # Only write to the listener owned by this guest.
    vm=$(pgrep -P "$guest_pid" -f 'qemu-system-x86_64')
    [[ $vm =~ ^[0-9]+$ && /proc/$vm/exe -ef /usr/bin/qemu-system-x86_64 ]]
    ss -H -lntp "src 127.0.0.1 sport = :$nbd_port" | grep -q "pid=$vm,"
    if [[ $phase == journal ]]; then return 0; fi
    # shellcheck disable=SC2034 # The controller reads this URL.
    volume=nbd://127.0.0.1:$nbd_port/fixture
    if [[ $phase == first || ( $phase == replay && ( $mode == remount || ${reclaim:-0} == 1 ) ) ]]; then
        if [[ $phase == first ]]; then mkdir first/state; fi
        socket=$tmp/first/state/nbd
        [[ ! -e $socket ]]
        setpriv --pdeathsig TERM systemd-socket-activate --listen="$socket" --accept --inetd \
            /usr/bin/nc -N -n 127.0.0.1 "$nbd_port" 2>"$phase/forwarder.log" &
        client=$!
        for _ in {1..100}; do
            [[ -S $socket ]] && break
            kill -0 "$client"
            sleep 0.05
        done
        [[ -S $socket ]]
    fi
}
check_uploads() {
    local report=${1:-$phase}.uploads.xml
    curl -q --noproxy '*' -fsS --max-time 10 --aws-sigv4 aws:amz:us-east-1:s3 \
        --config - "http://127.0.0.1:$port/fixture?uploads=" -o "$report" \
        <<<"user = \"fixture:$token\""
    python3 -B - "$report" <<'PY'
import sys
from xml.etree import ElementTree

root = ElementTree.parse(sys.argv[1]).getroot()
if (root.tag.rsplit("}", 1)[-1] != "ListMultipartUploadsResult"
        or root.findtext("{*}Bucket") != "fixture"
        or root.findtext("{*}IsTruncated") != "false"
        or root.find("{*}Upload") is not None):
    sys.exit("Could not verify an empty multipart upload list")
PY
}
stop_forwarder() {
    if [[ -n ${client:-} ]]; then
        kill -TERM "$client"
        wait "$client" || [[ $? == 143 ]]
        client=
        if [[ -S $socket ]]; then unlink "$socket"; fi
    fi
}
stop_adapter() {
    if [[ -n ${adapter_pid:-} ]]; then
        local child
        child=$(jq -er '."child-pid"' "$adapter_log.pid")
        [[ /proc/$child/exe -ef $adapter ]]
        grep -Eq "^PPid:[[:space:]]+$adapter_pid$" "/proc/$child/status"
        stop "$adapter_pid" "$child"
        adapter_pid=
        grep -q 'adapter stopped' "$adapter_log.log"
        if grep -Eq 'proxy error|conditional check failed|upstream failure' "$adapter_log.log"; then
            echo "Storage adapter failed during $phase" >&2
            return 1
        fi
    fi
}
finish_storage() {
    stop_forwarder
    echo drain >&"$input"
    expect_guest DRAINED
    echo stop >&"$input"
    expect_guest STOPPED
    wait "$guest_pid"
    guest_pid=
    check_disk
    (cd "$phase" && check_ext4 "$disk")
    stop_adapter
    check_uploads
    stop "$store" "$store_pid"
    store=
    if [[ -d objects/.minio.sys/multipart ]]; then
        local remnant
        remnant=$(find objects/.minio.sys/multipart -type f -print -quit)
        [[ -z $remnant ]] || { echo 'Residual multipart staging file' >&2; return 1; }
    fi
    echo "$phase multipart cleanup verified"
}
disk_identity() {
    stat -c '%d:%i:%s' "$disk"
    blkid -p -o value -s UUID "$disk"
}
wait_seed() {
    for _ in {1..300}; do
        [[ $(grep -c 'Client disconnected, drain complete' first/glide.log) == 2 ]] && break
        sleep 0.1
    done
    [[ $(grep -c 'Client disconnected, drain complete' first/glide.log) == 2 ]]
    [[ $(grep -c "Export 'fixture' drained successfully" first/glide.log) == 2 ]]
}
check_link() {
    # The seed transfer and comparison each open a separate connection.
    # Both disconnect drains must be over before A's synchronous write.
    grep -q 'Client selected export: fixture' first/glide.log
    [[ $(grep -c 'Client disconnected, drain complete' first/glide.log) == 2 ]]
    [[ $(grep -c 'NBD client connected' first/glide.log) == 3 ]]
    ss -H -ntp "src 127.0.0.1 sport = :$nbd_port" | grep -q "pid=$vm,"
    grep -Eq "^PPid:[[:space:]]+$guest_pid$" "/proc/$vm/status"
}
cache_counters() {
    local line
    echo counters >&"$input"
    IFS= read -r -t 2 -u "$output" line
    line=${line%$'\r'}
    [[ $line == 'CACHE_IO uptime='*' dev=vda stat='* ]]
    echo "$line" >>"$phase/serial.log"
    echo "$line"
}
hold_storage() {
    check_link
    owned_cache_vm
    kill -STOP "$vm"
    for _ in {1..100}; do
        if grep -Eq '^State:[[:space:]]+T ' "/proc/$vm/status"; then
            echo HELD
            return
        fi
        sleep 0.01
    done
    return 1
}
resume_storage() {
    owned_cache_vm
    grep -Eq '^State:[[:space:]]+T ' "/proc/$vm/status"
    kill -CONT "$vm"
    for _ in {1..100}; do
        if grep -Eq '^State:[[:space:]]+[RSD] ' "/proc/$vm/status"; then
            echo RESUMED
            return
        fi
        sleep 0.01
    done
    return 1
}
signal_cut() {
    [[ /proc/$vm/exe -ef /usr/bin/qemu-system-x86_64 ]]
    kill -KILL "$vm"
}
wait_cut() {
    local status=0
    wait "$guest_pid" || status=$?
    guest_pid=
    [[ $status == 137 ]]
    echo 'Storage QEMU exited 137 after SIGKILL'
}
save_cache() {
    stop_forwarder
    check_disk
    # Keep the complete unmounted cache image before journal or WAL replay.
    cp --sparse=always --reflink=never "$disk" first/before.img
    chmod 400 first/before.img
    cmp "$disk" first/before.img
    sha256sum first/before.img >first/before.sha256
}
