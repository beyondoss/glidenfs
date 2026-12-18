#!/usr/bin/env bash
# Common host-side setup for the isolated reference and client kernels.
release=$(uname -r)
kernel=/boot/vmlinuz-$release
if [[ $EUID = 0 || ! -r $kernel || ! -w /dev/kvm || $(uname -m) != x86_64 ]]; then
    echo 'Run unprivileged on x86_64 with KVM access and a readable matching kernel.' >&2
    exit 2
fi
umask 077
link_dir=${GLIDENFS_RESTART_NET:-}
if [[ -n $link_dir ]]; then
    [[ $link_dir =~ ^/dev/shm/glidenfs-link\.[a-zA-Z0-9_]{8}$ &&
       $(realpath -e "$link_dir") == "$link_dir" &&
       $(stat -c '%u:%a' "$link_dir") == "$EUID:700" ]] || exit 2
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/glidenfs-linux.XXXXXXXX")
pid=
cleanup() {
    local status=$?
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [[ -n ${glide_pid:-} ]]; then
        stop_glide || status=1
    fi
    if [[ -f $tmp/diagnostics ]]; then tr -d '\r' <"$tmp/diagnostics" >&2; fi
    rm -r -- "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 0' TERM INT HUP
root=$tmp/root
mkdir -p "$root"/{bin,dev,etc,proc,run,sys,tmp,mods,var/lib/nfs}
: >"$root/modules"

# Only call ldd on trusted, locally built programs and installed system tools.
add_tool() {
    local exe=$1 name=$2 lib
    install -m755 "$exe" "$root/bin/$name"
    if ! ldd "$exe" >"$tmp/deps" 2>&1; then
        grep -q 'not a dynamic executable' "$tmp/deps" || exit 1
    fi
    awk '{for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' "$tmp/deps" |
        while read -r lib; do
            [[ -e $root$lib ]] || install -Dm755 "$lib" "$root$lib"
        done
}

add_sqlite() {
    add_tool "$(command -v sqlite3)" sqlite3
    install -m755 "$(dirname "${BASH_SOURCE[0]}")/sqlite-scan" "$root/bin/sqlite-scan"
    install -m755 "$(dirname "${BASH_SOURCE[0]}")/sqlite-raw" "$root/bin/sqlite-raw"
    find "$root" -name libsqlite3.so.0 -exec sha256sum '{}' \; >&2
}

build_image() {
    local module src mod target
    add_tool "$(command -v busybox)" busybox
    for module in virtio_pci virtio_net "$@"; do
        modprobe --show-depends "$module"
    done | awk '$1=="insmod" && !seen[$2]++ {print $2}' |
        while read -r src; do
            mod=${src##*/}
            target=/mods/${mod%%.ko*}.ko
            case "$src" in
                *.xz) xz -dc "$src" ;;
                *.zst) zstd -dc "$src" ;;
                *.gz) gzip -dc "$src" ;;
                *.ko) cat "$src" ;;
                *) exit 1 ;;
            esac >"$root$target"
            echo "$target" >>"$root/modules"
        done
    (cd "$root" || exit 1; find . -print0 | cpio --null --quiet -o -H newc -R 0:0) >"$tmp/initrd"
    if [[ -n $link_dir ]]; then
        echo "Linux $release, isolated Ethernet $link_dir" >&2
    else
        echo "Linux $release${port:+, TCP 127.0.0.1:$port}" >&2
    fi
    sha256sum "$kernel" "$root/init" "$root/bin/"* >&2
}
