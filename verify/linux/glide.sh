#!/usr/bin/env bash
# Sourced inside the unprivileged QEMU launcher. No host block device.
start_glide() {
    local bin=$1
    [[ -x $bin && -f $bin && ${tmp:?} = /* && $tmp != *[!a-zA-Z0-9./_-]* ]] || exit 2
    mkdir "$tmp/cache"
    cat >"$tmp/glide.toml" <<EOF
[cache]
dir="$tmp/cache"
disk_size_gb=0.25
memory_size_gb=0.05
ssd_cache_size_gb=0.05

[storage]
url="memory:///"

[servers.nbd]
unix_socket="$tmp/nbd"

[[servers.nbd.exports]]
name="fixture"
size_gb=0.0625
EOF
    sha256sum "$bin" "$tmp/glide.toml" >&2
    (cd "$tmp" && exec env -i PATH=/usr/bin:/bin HOME="$tmp" TMPDIR="$tmp" RUST_LOG=error "$bin" run --config "$tmp/glide.toml") >"$tmp/glide.log" 2>&1 &
    glide_pid=$!
    for _ in {1..100}; do
        [[ -S $tmp/nbd ]] && break
        kill -0 "$glide_pid" || exit 1
        sleep 0.1
    done
    [[ -S $tmp/nbd ]]
    volume="nbd+unix:///fixture?socket=$tmp/nbd"
    timeout 30 qemu-img convert -n -f raw -O raw "$tmp/volume.img" "$volume"
    timeout 30 qemu-img compare -f raw -F raw "$tmp/volume.img" "$volume" >&2
    echo "BACKING GlideFS NBD with memory object store" >&2
}

stop_glide() {
    local failed=0
    kill -TERM "$glide_pid" 2>/dev/null || failed=1
    for _ in {1..100}; do
        kill -0 "$glide_pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$glide_pid" 2>/dev/null; then
        echo "GlideFS fixture did not stop after SIGTERM" >&2
        failed=1
        kill -KILL "$glide_pid" || true
    fi
    wait "$glide_pid" || failed=1
    tail -n 12 "$tmp/glide.log" >&2
    if grep -Eq 'ERROR|Drain incomplete|Drain error|Failed to drain|Shutdown drain failed' "$tmp/glide.log"; then
        echo "GlideFS reported a storage error" >&2
        failed=1
    fi
    return "$failed"
}
