#!/usr/bin/env bash
# Sourced by persistent.sh. All processes are children of the probe or
# its private Bubblewrap launchers, with --die-with-parent on both daemons.
# shellcheck disable=SC2034,SC2154
wait_event() {
    local deadline=$((SECONDS+30))
    until grep -qE "$1" first/glide.log; do
        kill -0 "$worker"
        if ((SECONDS >= deadline)); then
            echo "Timed out waiting for $1" >&2
            return 1
        fi
        sleep 0.01
    done
}
wait_client() {
    local deadline=$((SECONDS+30))
    until [[ $(grep -c 'nbd_receive_simple_reply.*success' first/io.trace || true) == "$1" ]] &&
        grep -q 'T (stopped)' "/proc/$client/status"; do
        kill -0 "$client"
        if ((SECONDS >= deadline)); then
            echo "Missing write/flush acknowledgment $1" >&2
            return 1
        fi
        sleep 0.01
    done
}
# No endpoint arguments. Check the launcher, its recorded child and the
# child's executable before every signal to the disposable store.
signal_store() {
    kill -0 "$store"
    [[ /proc/$store_pid/exe -ef $minio ]]
    grep -Eq "^PPid:[[:space:]]+$store$" "/proc/$store_pid/status"
    kill "-$1" "$store_pid"
    if [[ $1 == STOP ]]; then
        for _ in {1..100}; do
            if grep -q 'T (stopped)' "/proc/$store_pid/status"; then return; fi
            sleep 0.01
        done
        echo 'Could not pause local store' >&2
        return 1
    fi
}
phase=first
start_minio
bucket -X PUT
start_glide
# Overwrite block 8 while it is being published, and dirty block 9.
head -c 131072 /dev/urandom >payload1
head -c 262144 /dev/urandom >payload2
truncate -s 64M expected.img
dd if=payload2 of=expected.img bs=131072 seek=8 conv=notrunc status=none
sha256sum payload1 payload2 expected.img | tee hashes
: >first/io.trace
qemu-io -T 'enable=nbd_*' -f raw -t writeback \
    -c 'write -q -s payload1 1048576 131072' -c flush -c 'sigraise 19' \
    -c 'write -q -s payload2 1048576 262144' -c flush -c 'sigraise 19' \
    "$volume" >first/io.trace 2>&1 &
client=$!
wait_client 2
signal_store STOP
kill -USR1 "$glide_pid"
wait_event 'starting flush.*dirty_blocks.*1 '
cmp -n 131072 -i 0:1048576 payload1 first/state/cache/fixture.flushing
kill -CONT "$client"
wait_client 4
signal_store CONT
wait_event 'flush complete.*blocks_claimed'
signal_store STOP
kill -USR1 "$glide_pid"
wait_event 'starting flush.*dirty_blocks.*2 '
if [[ $mode == rotation ]]; then
    kill_glide
else
    signal_store CONT
    wait_event 'flush complete.*blocks_claimed.*2 '
    kill -CONT "$client"
    wait "$client"
    client=
    stop_glide
fi
if [[ $mode == rotation ]]; then
    signal_store CONT
    kill -KILL "$client"
    wait "$client" 2>/dev/null || true
    client=
    mkdir before
    cp --sparse=always --reflink=auto first/state/cache/fixture.* before/
    sha256sum before/fixture.* >>hashes
    cmp -n 262144 -i 0:1048576 payload2 before/fixture.flushing
    cmp -n 262144 -i 0:1048576 /dev/zero before/fixture.cache
fi
# The cut is conclusive only after both write/flush pairs succeeded.
awk '
    received == 4 { next }
    /^nbd_send_request/ {
        if (sent != received) exit 1
        sent++
        if (sent % 2 && !/\(write\)/) exit 1
        if (!(sent % 2) && !/\(flush\)/) exit 1
    }
    /^nbd_receive_simple_reply/ {
        if (!/error = 0 \(success\)/ || ++received != sent) exit 1
    }
    END { if (sent < 4 || received < 4) exit 1 }
' first/io.trace
bucket >first.list.xml
phase=second
start_glide
readback
stop "$worker" "$glide_pid"
worker=
bucket >final.list.xml
stop "$store" "$store_pid"
store=
grep -E 'rotation_seq|flush recovery complete' second/glide.log || true
cmp expected.img second/read.img
echo "$mode restart readback passed"
if grep -E 'Drain incomplete|Drain error|Failed to drain|ERROR' first/glide.log second/glide.log >&2; then
    exit 1
fi
grep -q 'Shutdown complete' second/glide.log
