#!/usr/bin/env bash
# Probe recovery of a disposable GlideFS NBD volume. See persistent.md.
set -euo pipefail
umask 077
mode=${2:-clean}
if [[ $EUID == 0 || $# -gt 2 || ! ${1:-}:$mode =~ ^(file:clean|minio:(clean|crash-same|crash-fresh|rotation|rotation-clean|nfs|nfs-writeback|nfs-drained|remount))$ ]]; then
    echo 'Run as an unprivileged user with persistent.sh file or persistent.sh minio [crash-same|crash-fresh|rotation|rotation-clean|remount]' >&2
    exit 2
fi
backend=$1
storage_vm=${GLIDENFS_STORAGE_VM:-0}
[[ $storage_vm == 0 || ( $storage_vm == 1 && $mode == nfs* ) ]] || exit 2
if [[ $mode == nfs-writeback ]]; then [[ $storage_vm == 1 ]] || exit 2; fi
if [[ $mode == remount ]]; then
    storage_vm=1
    candidate=$(realpath -e "${CANDIDATE:?Set CANDIDATE to the development server}")
    probe=$(realpath -e "${PROBE:-target/debug/mount-probe}")
fi
glide=$(realpath "${GLIDEFS:-$(command -v glidefs)}")
if [[ $backend == minio ]]; then
    if [[ -n ${MINIO_TEST_ADAPTER:-} ]]; then
        adapter=$(realpath "$MINIO_TEST_ADAPTER")
    fi
    minio=$(realpath "${MINIO:-$(command -v minio)}")
fi
cd "$(dirname "$0")/../.."
source_dir=$PWD/verify/linux
mkdir -p target
tmp=$(mktemp -d "$PWD/target/persistent.XXXXXXXX")
echo "Evidence $tmp ($backend $mode)"
cd "$tmp"
mkdir objects

# GlideFS attempts kernel device registration and uses a fixed handoff
# socket. Both daemons get private /dev and /run. Only MinIO can see the
# backing directory in S3 mode. Neither can see the independent readbacks.
clean=(env -i PATH=/usr/bin:/bin HOME=/test TMPDIR=/test)
sandbox=(bwrap --unshare-user --die-with-parent --ro-bind /usr /usr
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
    --dev /dev --proc /proc --tmpfs /run --dir /run/glidefs
    --tmpfs /test --chdir /test)
cleanup() {
    for pid in "${adapter_pid:-}" "${client:-}" "${worker:-}" "${store:-}"; do
        if [[ -n $pid ]]; then
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
stop() {
    local launcher=$1 child=$2 deadline=$((SECONDS + 60))
    if [[ $backend == file ]]; then deadline=$((SECONDS + 10)); fi
    kill -TERM "$child"
    while (( SECONDS < deadline )); do
        if ! kill -0 "$launcher" 2>/dev/null; then
            wait "$launcher"
            return
        fi
        sleep 0.1
    done
    echo "Shutdown timed out for $child" >&2
    return 1
}

sha256sum "$glide"
"${clean[@]}" "${sandbox[@]}" --ro-bind "$glide" /glidefs -- /glidefs --version
if [[ $backend == minio ]]; then
    sha256sum "$minio"
    "${clean[@]}" "${sandbox[@]}" --ro-bind "$minio" /minio -- /minio --version
    # Keep fixture listeners below the usual Linux ephemeral range.
    port=$(shuf -i 30000-31383 -n1)
    endpoint=http://127.0.0.1:$port
    token=$(openssl rand -hex 24)
fi
start_adapter() {
    if [[ -n ${adapter:-} && -z ${adapter_pid:-} ]]; then
        echo 'TEST ONLY: serialized conditional DELETE adapter'
        adapter_log=adapter
        local guest=
        if [[ $storage_vm == 1 ]]; then
            adapter_log=$phase.adapter
            guest=remount
        fi
        sha256sum "$adapter" | tee "$adapter_log.sha256"
        "${clean[@]}" FIXTURE_SECRET="$token" FIXTURE_GUEST="$guest" FIXTURE_CLOSE="${GLIDENFS_FRESH_HTTP:-0}" \
            "${sandbox[@]}" --ro-bind "$adapter" /adapter \
            --info-fd 3 -- /adapter "$port" 3>"$adapter_log.pid" >"$adapter_log.addr" 2>"$adapter_log.log" &
        adapter_pid=$!
        for _ in {1..100}; do
            kill -0 "$adapter_pid"
            if [[ -s $adapter_log.addr ]]; then
                endpoint=$(<"$adapter_log.addr")
                [[ $endpoint =~ ^http://127\.0\.0\.1:[0-9]+$ ]] || exit 1
                return
            fi
            sleep 0.1
        done
        echo 'Adapter startup timed out' >&2
        return 1
    fi
}
start_minio() {
    "${clean[@]}" MINIO_BROWSER=off MINIO_UPDATE=off MINIO_CALLHOME_ENABLE=off \
        MINIO_ROOT_USER=fixture MINIO_ROOT_PASSWORD="$token" "${sandbox[@]}" \
        --ro-bind "$minio" /minio --bind "$tmp/objects" /objects --info-fd 3 \
        -- /minio server --quiet --address "127.0.0.1:$port" /objects \
        3>"$phase.minio.pid" >"$phase.minio.log" 2>&1 &
    store=$!
    for _ in {1..300}; do
        kill -0 "$store"
        if [[ -s $phase.minio.pid ]]; then
            store_pid=$(jq -er '."child-pid"' "$phase.minio.pid")
            if ss -H -lntp "src 127.0.0.1 sport = :$port" | grep -q "pid=$store_pid," &&
                curl -q --noproxy '*' -fs --max-time 1 "http://127.0.0.1:$port/minio/health/cluster" -o /dev/null; then
                start_adapter
                return
            fi
        fi
        sleep 0.1
    done
    echo 'MinIO startup timed out' >&2
    return 1
}
bucket() {
    # A timed-out create can already have taken effect. Never replay it.
    if [[ $# == 2 && $1 == -X && $2 == PUT ]]; then
        local status
        status=$(curl -q --noproxy '*' -fsS --max-time 30 --aws-sigv4 aws:amz:us-east-1:s3 \
            --config - -X PUT -o /dev/null -w '%{http_code}' "$endpoint/fixture" \
            <<<"user = \"fixture:$token\"") || return
        [[ $status == 200 ]] || { echo "Bucket creation returned HTTP $status" >&2; return 1; }
        return 0
    fi
    curl -q --noproxy '*' -fsS --retry 2 --max-time 5 --aws-sigv4 aws:amz:us-east-1:s3 \
        --config - "$@" "$endpoint/fixture" <<<"user = \"fixture:$token\""
}
adapter_control() {
    local url="$endpoint/fixture/etag-check" etag result
    local opts=(-q --noproxy '*' --max-time 30 --silent --show-error --aws-sigv4 aws:amz:us-east-1:s3 --config -)
    etag=$(curl "${opts[@]}" --fail -X PUT --data-binary 'test' -o /dev/null -w '%header{etag}' "$url" <<<"user = \"fixture:$token\"") || return
    [[ -n $etag ]] || return 1
    result=$(curl "${opts[@]}" -X DELETE -H 'If-Match: "stale"' -o /dev/null -w '%{http_code}' "$url" <<<"user = \"fixture:$token\"") || return
    [[ $result == 412 ]] || return 1
    result=$(curl "${opts[@]}" --fail "$url" <<<"user = \"fixture:$token\"") || return
    [[ $result == test ]] || return 1
    result=$(curl "${opts[@]}" -X DELETE -H "If-Match: $etag" -o /dev/null -w '%{http_code}' "$url" <<<"user = \"fixture:$token\"") || return
    [[ $result == 204 ]] || return 1
    result=$(curl "${opts[@]}" -o /dev/null -w '%{http_code}' "$url" <<<"user = \"fixture:$token\"") || return
    [[ $result == 404 ]] || return 1
    echo 'Adapter control passed' >"$adapter_log.control"
}
start_glide() {
    if [[ $phase == first && -n ${adapter_pid:-} ]]; then adapter_control; fi
    local mounts=() api_port='' api_code=''
    mkdir "$phase" "$phase/state"
    if [[ $phase == second && ($mode == crash-same || $mode == rotation* || $mode == nfs*) ]]; then
        mv first/state/cache second/state/cache
    fi
    cat >"$phase/state/glide.toml" <<EOF
[cache]
dir="/test/state/cache"
disk_size_gb=0.25
memory_size_gb=0.05
ssd_cache_size_gb=0.05

[servers.nbd]
unix_socket="/test/state/nbd"

EOF
    if [[ ${GLIDEFS_HOLDER_API:-0} == 1 && $phase == first ]]; then
        api_port=$(shuf -i 31384-32767 -n1)
        echo "api_address = \"127.0.0.1:$api_port\"" >>"$phase/state/glide.toml"
    else
        cat >>"$phase/state/glide.toml" <<EOF
[[servers.nbd.exports]]
name="fixture"
size_gb=0.0625
EOF
    fi
    echo '[storage]' >>"$phase/state/glide.toml"
    if [[ $backend == minio ]]; then
        cat >>"$phase/state/glide.toml" <<EOF
url="s3://fixture/"

[aws]
endpoint="$endpoint"
region="us-east-1"
access_key_id="fixture"
secret_access_key="\${FIXTURE_SECRET}"
allow_http="true"
EOF
    else
        mounts=(--bind "$tmp/objects" /objects)
        echo 'url="file:///objects"' >>"$phase/state/glide.toml"
    fi
    "${clean[@]}" RUST_LOG=info FIXTURE_SECRET="${token:-}" "${sandbox[@]}" \
        --ro-bind "$glide" /glidefs --bind "$tmp/$phase/state" /test/state \
        "${mounts[@]}" --info-fd 3 -- /glidefs run --config /test/state/glide.toml \
        3>"$phase/glide.pid" >"$phase/glide.log" 2>&1 &
    worker=$!
    for _ in {1..300}; do
        kill -0 "$worker"
        if [[ -S $phase/state/nbd ]]; then
            glide_pid=$(jq -er '."child-pid"' "$phase/glide.pid")
            volume="nbd+unix:///fixture?socket=$tmp/$phase/state/nbd"
            if [[ -n $api_port ]]; then
                if ! ss -H -lntp "src 127.0.0.1 sport = :$api_port" | grep -q "pid=$glide_pid,"; then
                    sleep 0.1
                    continue
                fi
                api_code=$(curl -q --noproxy '*' --max-time 15 -sS -X PUT -H 'Content-Type: application/json' \
                    -d '{"size_gb":0.0625,"transport":"nbd"}' -o "$phase/create.json" -w '%{http_code}' \
                    "http://127.0.0.1:$api_port/api/exports/fixture?intent=create&holder=1:1&class=instance")
                [[ $api_code == 200 || $api_code == 201 ]] || { echo "Export creation failed HTTP $api_code" >&2; return 1; }
            fi
            return
        fi
        sleep 0.1
    done
    echo 'GlideFS startup timed out' >&2
    return 1
}
check_ext4() {
    local image=$1 written ahead
    local -x LC_ALL=C TZ=UTC0
    timeout 10 debugfs -R stats "$image" >superblock.log
    grep -q '^Filesystem magic number:  *0xEF53' superblock.log
    if [[ $mode == nfs-writeback && $image == replay.img ]]; then
        grep -q '^Filesystem state:  *clean with errors$' superblock.log
    else
        grep -q '^Filesystem state:  *clean$' superblock.log
    fi
    if grep -Eq 'needs_recovery|orphan_present' superblock.log; then return 1; fi
    # A guest RTC can round into the next second at unmount. Wait only
    # for that small skew before the first read-only check. A larger
    # difference fails, and every e2fsck diagnostic still fails below.
    written=$(date -d "$(sed -n 's/^Last write time: *//p' superblock.log)" +%s)
    ahead=$((written - $(date +%s)))
    if ((ahead > 0)); then
        echo "Guest filesystem timestamp ahead by ${ahead}s" >&2
        ((ahead <= 2)) || return 1
        sleep "$ahead"
    fi
    timeout 30 e2fsck -fn "$image" >fsck.log 2>&1
    # Free-space discrepancies can still yield a zero exit code.
    awk -v label="$image:" '
        /^e2fsck [0-9]/ { next }
        /^Pass [1-5]: Checking / { pass[$2]=1; next }
        $1==label && $2~/^[0-9]+\/[0-9]+$/ && $3=="files" && $NF=="blocks" { summary++; next }
        { print >"/dev/stderr"; bad=1 }
        END { exit (bad || length(pass)!=5 || summary!=1) }
    ' fsck.log
}
readback() {
    timeout 30 qemu-img convert -f raw -O raw "$volume" "$phase/read.img"
    sha256sum "$phase/read.img" | tee -a hashes
}
kill_glide() {
    local status=0
    kill -KILL "$glide_pid"
    wait "$worker" || status=$?
    worker=
    [[ $status == 137 ]]
}
crash_glide() {
    local deadline=$((SECONDS + 30))
    # Stop the client after FLUSH to hold its NBD connection open. Closing
    # the client first would trigger GlideFS's automatic disconnect drain.
    qemu-io -T 'enable=nbd_*' -f raw -t writeback -c 'write -q -s payload 1048576 4096' \
        -c flush -c 'sigraise 19' "$volume" >first/client.log 2>&1 &
    client=$!
    while ! grep -q '^State:.*T (stopped)' "/proc/$client/status"; do
        kill -0 "$client"
        (( SECONDS < deadline )) || return 1
        sleep 0.001
    done
    kill_glide
    kill -KILL "$client"
    wait "$client" 2>/dev/null || true
    client=
    # Require exactly the two requests, in order, with successful replies.
    grep -E '^nbd_(send_request|receive_simple_reply)' first/client.log >first/io.trace
    awk '
        NR==1 && /nbd_send_request.*\(write\)/ { ok++ }
        (NR==2 || NR==4) && /nbd_receive_simple_reply.*error = 0 \(success\)/ { ok++ }
        NR==3 && /nbd_send_request.*\(flush\)/ { ok++ }
        END { exit !(NR==4 && ok==4) }
    ' first/io.trace
    cat first/io.trace
    if grep -E 'Draining export|disconnect|Shutdown complete' first/glide.log >&2; then
        return 1
    fi
    bucket >first.list.xml
}
stop_glide() {
    local log=$phase/glide.log
    stop "$worker" "$glide_pid"
    worker=
    grep -F 'cache drained and closed' "$log"
    grep -F 'Shutdown complete' "$log"
    if grep -E 'Drain incomplete|Drain error|Failed to drain|ERROR' "$log" >&2; then
        return 1
    fi
}

if [[ $storage_vm == 1 ]]; then
    # shellcheck source=verify/linux/storage-vm.sh
    source "$source_dir/storage-vm.sh"
fi
if [[ $mode == remount ]]; then
    # shellcheck source=verify/linux/persistent-remount.sh
    source "$source_dir/persistent-remount.sh"
    exit 0
fi
if [[ $mode == rotation* ]]; then
    # shellcheck source=verify/linux/persistent-rotation.sh
    source "$source_dir/persistent-rotation.sh"
    exit 0
fi
if [[ $mode == nfs* ]]; then
    # The Rust driver owns the VM and sends the cut instruction directly
    # after the last verified RPC reply, before closing its NFS connection.
    # shellcheck source=verify/linux/recovery.sh
    source "$source_dir/recovery.sh"
    exit 0
fi
head -c 4096 /dev/urandom >payload
truncate -s 64M expected.img
dd if=payload of=expected.img bs=4096 seek=256 conv=notrunc status=none
sha256sum payload expected.img | tee hashes
phase=first
if [[ $backend == minio ]]; then
    start_minio
    bucket -X PUT
fi
start_glide
if [[ $mode == clean ]]; then
    timeout 15 qemu-io -f raw -t writeback -c 'write -q -s payload 1048576 4096' -c flush "$volume"
    readback
    cmp expected.img first/read.img
    kill -USR1 "$glide_pid"
    for _ in {1..300}; do
        grep -Eq 'Drain (complete|incomplete)' first/glide.log && break
        sleep 0.1
    done
    grep -E 'Drain (complete|incomplete)' first/glide.log
    stop_glide
    grep -q 'Drain complete' first/glide.log
    if [[ $backend == minio ]]; then
        bucket >first.list.xml
        stop "$store" "$store_pid"
        store=
    fi
else
    crash_glide
fi

phase=second
if [[ $backend == minio && $mode == clean ]]; then
    start_minio
    bucket >second.list.xml
    cmp first.list.xml second.list.xml
fi
start_glide
readback
stop_glide
if [[ $backend == minio ]]; then
    bucket >final.list.xml
    stop "$store" "$store_pid"
    store=
fi
cmp expected.img second/read.img
echo "$mode restart readback passed"
