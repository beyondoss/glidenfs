#!/usr/bin/env bash
# Boot a fresh Linux nfsd on disposable ext4 images. See linux/README.md.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
port=${1:-}
if [[ $# -lt 1 || $# -gt 4 || ! $port =~ ^[1-9][0-9]{3,4}$ ]] || ((port < 1024 || port > 65535)); then
    echo 'usage: verify/linux.sh PORT [CANDIDATE] [GLIDEFS]' >&2
    exit 2
fi
fault=${GLIDENFS_FAULT:-0}
restart=${GLIDENFS_RESTART:-0}
if [[ $restart != 0 && ( $restart != 1 || $# -lt 3 || -z $2 || ( $# == 3 && -z $3 ) ||
    $fault != 0 || -n ${SUITE_DIR:-} || ${GLIDENFS_SQLITE:-0} != 0 ) ]]; then
    echo 'Restart requires a disposable candidate guest with GlideFS backing.' >&2
    exit 2
fi
if [[ $fault != 0 && ( $fault != 1 || $# -gt 2 || -n ${SUITE_DIR:-} ) ]]; then
    echo 'Writeback fault tests require GLIDENFS_FAULT=1 and a disposable raw volume.' >&2
    exit 2
fi
# shellcheck source=verify/linux/image.sh
source "$(dirname "$0")/linux/image.sh"
network=(-netdev "user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:$port-:2049")
if [[ -n $link_dir ]]; then
    [[ $restart == 1 ]] || exit 2
    touch "$root/direct"
    network=(-netdev "hubport,id=net,hubid=0")
    for client in client-a client-b; do
        network+=(-netdev "stream,id=$client,server=on,addr.type=unix,addr.path=$link_dir/$client"
            -netdev "hubport,id=hub-$client,hubid=0,netdev=$client")
    done
fi
install -m755 "$(dirname "$0")/linux/init" "$root/init"
if [[ $restart == 1 ]]; then
    install -m755 "$(dirname "$0")/linux/restart-init" "$root/restart-init"
    sha256sum "$root/restart-init" >&2
fi
if [[ ${GLIDENFS_SQLITE:-0} == 1 ]]; then add_sqlite; fi
if [[ -n ${SUITE_DIR:-} ]]; then
    [[ $SUITE_DIR =~ ^suite-[0-9a-f]{16}$ ]] || { echo "Invalid SUITE_DIR" >&2; exit 2; }
    echo "$SUITE_DIR" >"$root/suite-dir"
    if [[ ${SUITE_TREE:-0} == 3 ]]; then
        # Special inodes are created only on a disposable raw guest disk.
        [[ $# -le 2 && ${GLIDENFS_SQLITE:-0} == 0 ]] || exit 2
        add_tool "$(command -v nc.openbsd)" tree-socket
        echo 3 >"$root/suite-tree"
    elif [[ ${SUITE_TREE:-0} == 1 || ${SUITE_TREE:-0} == 2 ]]; then
        echo "$SUITE_TREE" >"$root/suite-tree"
    fi
fi
for name in exportfs nfsdcld rpc.mountd; do
    add_tool "$(command -v "$name")" "$name"
done
if [[ -n ${2:-} ]]; then
    add_tool "$(realpath -e "$2")" glidenfs
    add_tool "$(command -v setpriv)" setpriv
fi
modules=(virtio_blk ext4 nfsd)
format=()
if [[ $fault == 1 ]]; then
    modules+=(dm_mod)
    format=(-b 4096)
    for name in dmsetup filefrag dd; do
        add_tool "$(command -v "$name")" "fault-$name"
    done
    install -m644 "$(dirname "$0")/linux/fault" "$root/fault"
    sha256sum "$root/fault" >&2
fi
build_image "${modules[@]}"
for disk in root volume; do
    truncate -s 64M "$tmp/$disk.img"
    mkfs.ext4 -q "${format[@]}" "$tmp/$disk.img"
done

volume=$tmp/volume.img
if [[ $# == 4 ]]; then
    # Recovery mode. The persistent fixture owns, seeds and retains NBD.
    store=$(realpath "$(dirname "$0")/../target")
    [[ -z $3 && -S $4 && $4 == "$store"/persistent.????????/first/state/nbd &&
       $4 == "$(realpath "$4")" && $4 != *[!a-zA-Z0-9./_-]* ]] || exit 2
    volume="nbd+unix:///fixture?socket=$4"
elif [[ -n ${3:-} ]]; then
    # shellcheck source=verify/linux/glide.sh
    source "$(dirname "$0")/linux/glide.sh"
    start_glide "$(realpath -e "$3")"
fi

# A private Ethernet hub or a single loopback forward, never both.
coproc VM {
    exec qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
        -no-reboot -accel kvm -cpu host -m 512 -smp 2 -serial stdio \
        -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS0 panic=1 quiet' \
        -drive "file=$tmp/root.img,format=raw,if=virtio" \
        -drive "file=$volume,format=raw,if=virtio" \
        "${network[@]}" \
        -device virtio-net-pci,netdev=net
}
pid=$VM_PID
input=${VM[1]}
output=${VM[0]}
trap 'echo observe >&"$input"' USR1
if [[ $restart == 1 ]]; then
    trap 'echo restart >&"$input"' USR2
elif [[ $fault == 1 ]]; then
    trap 'echo writeback >&"$input"' USR2
elif [[ ${GLIDENFS_SQLITE:-0} == 1 ]]; then
    trap 'echo sqlite-raw >&"$input"' USR2
fi
while :; do
    if IFS= read -r -u "$output" line; then
        line=${line%$'\r'}
        case "$line" in
            'OBSERVED REMOUNT')
                [[ $restart == 1 ]] || exit 1
                trap 'echo finish >&"$input"' USR2
                echo "$line" ;;
            READY|OBSERVED\ *) echo "$line" ;;
            'FAULT EIO'|'FAULT OLD'|'FAULT UPDATED') [[ $fault == 1 ]] || exit 1; echo "$line" ;;
            *) echo "$line" >&2 ;;
        esac
    else
        status=$?
        ((status > 128)) && continue
        echo 'Linux reference guest exited unexpectedly' >&2
        exit 1
    fi
done
