#!/usr/bin/env bash
# Reuse the verification guests' initramfs builder. No host mounts or network.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
src=$(dirname "$0")
source "$src/image.sh"
trap 'exit 1' TERM INT HUP
install -m755 "$src/demo-init" "$root/init"
add_tool "$1" glidenfs
add_tool "$2" br_mount
for tool in ip nsenter mount getent mount.nfs; do
    add_tool "$(command -v "$tool")" "$tool"
done
ln -s bin "$root/sbin"
mkdir "$root/usr"
ln -s ../bin "$root/usr/bin"
install -m644 /etc/protocols "$root/etc/protocols"
install -m644 /etc/netconfig "$root/etc/netconfig"
printf 'root:x:0:0:root:/:/bin/sh\n' >"$root/etc/passwd"
printf 'root:x:0:\n' >"$root/etc/group"
build_image virtio_blk ext4 nfsv4 veth fuse 2>"$tmp/diagnostics"
rm "$tmp/diagnostics"
truncate -s 2G "$tmp/volume.img"
mkfs.ext4 -q "$tmp/volume.img"
timeout 60 qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
    -no-reboot -accel kvm -cpu host -m 1024 -smp 2 -serial stdio -nic none \
    -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS0 panic=1 quiet' \
    -drive "file=$tmp/volume.img,format=raw,if=virtio" | tr -d '\r' | tee "$tmp/output"
grep -Fxq 'Shared volume verified.' "$tmp/output"
