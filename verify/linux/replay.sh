#!/usr/bin/env bash
# Run only in the private directory of a storage cut. The input stays offline.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
src=$(dirname "$0")
# shellcheck source=verify/linux/image.sh
source "$src/image.sh"
trap 'exit 1' TERM INT HUP
install -m755 "$src/replay-init" "$root/init"
case ${GLIDENFS_SQLITE_REPLAY:-0} in
    0) ;;
    1) add_sqlite ;;
    spill) add_sqlite; touch "$root/spill" ;;
    *) exit 1 ;;
esac
build_image virtio_blk ext4
[[ -f second/read.img && ! -e replay.img && ! -L replay.img ]]
cp --reflink=auto second/read.img replay.img
timeout 45 qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
    -no-reboot -accel kvm -cpu host -m 256 -smp 1 -serial stdio -nic none \
    -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS0 panic=1 quiet' \
    -drive file=replay.img,format=raw,if=virtio >recovery-console.log 2>&1
tr -d '\r' <recovery-console.log >journal.log
grep -qx GLIDENFS_UNMOUNTED journal.log
if grep -Ei '(EXT4-fs|JBD2).*(warn|error|abort|corrupt|failed)|I/O error|kernel panic' journal.log >&2; then
    if [[ ${1:-} == nfs-writeback ]]; then exit 44; fi
    exit 1
fi
