#!/usr/bin/env bash
# Sourced by persistent.sh. Each storage guest gets a new physical allocation.
# shellcheck disable=SC2154
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
stop_fixture() {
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
    disk=$tmp/$phase/cache.img
    fallocate -l 512M "$disk"
    mkfs.ext4 -q -E nodiscard "$disk"
    check_disk
    local nbd_port
    nbd_port=$(shuf -i 24000-29999 -n1)
    coproc CACHE {
        exec env -i PATH="$PATH" GLIDENFS_TEST_TOKEN="$token" bash "$source_dir/cache-guest.sh" \
            "$glide" "$disk" "${endpoint##*:}" "$nbd_port" "$phase"
    }
    guest_pid=$CACHE_PID
    input=${CACHE[1]}
    output=${CACHE[0]}
    expect_guest READY
    # Only write to the listener owned by this guest.
    local vm
    vm=$(pgrep -P "$guest_pid" -f 'qemu-system-x86_64')
    [[ $vm =~ ^[0-9]+$ && /proc/$vm/exe -ef /usr/bin/qemu-system-x86_64 ]]
    ss -H -lntp "src 127.0.0.1 sport = :$nbd_port" | grep -q "pid=$vm,"
    volume=nbd://127.0.0.1:$nbd_port/fixture
    if [[ $phase == first ]]; then
        mkdir first/state
        socket=$tmp/first/state/nbd
        systemd-socket-activate --listen="$socket" --accept --inetd \
            /usr/bin/nc -N -n 127.0.0.1 "$nbd_port" 2>first/forwarder.log &
        client=$!
        for _ in {1..100}; do
            [[ -S $socket ]] && break
            kill -0 "$client"
            sleep 0.05
        done
        [[ -S $socket ]]
    fi
}
finish_storage() {
    if [[ -n ${client:-} ]]; then
        kill -TERM "$client"
        wait "$client" || [[ $? == 143 ]]
        client=
    fi
    echo drain >&"$input"
    expect_guest DRAINED
    echo stop >&"$input"
    expect_guest STOPPED
    wait "$guest_pid"
    guest_pid=
    check_disk
    stop "$store" "$store_pid"
    store=
}
phase=first
start_minio
bucket -X PUT
if [[ -n ${adapter_pid:-} ]]; then adapter_control; fi
start_storage
truncate -s 64M blank.img
mkfs.ext4 -q blank.img
timeout 90 qemu-img convert -n -f raw -O raw blank.img "$volume"
timeout 60 qemu-img compare -f raw -F raw blank.img "$volume"
python3 -B "$source_dir/../restart_mount.py" "$candidate" --probe "$probe" --direct --persistent "$socket"
readback
finish_storage

phase=second
start_minio
start_storage
readback
finish_storage

cmp first/read.img second/read.img
[[ $(stat -c %s second/read.img) == 67108864 ]]
e2fsck -fn second/read.img
debugfs -R 'cat /export/v000/d000/shared/first' second/read.img >second/observed
printf 'client B locked replacement\n' | cmp - second/observed
echo 'PASS complete 64 MiB image and handed-off file after independent fresh-cache restart'
