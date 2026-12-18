#!/usr/bin/env bash
# Disposable GlideFS VM. Its single disk is a dedicated, preallocated cache.
set +x
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/dev/shm
[[ $# == 5 && ${GLIDENFS_TEST_TOKEN:-} =~ ^[a-f0-9]{48}$ ]] || exit 2
token=$GLIDENFS_TEST_TOKEN
unset GLIDENFS_TEST_TOKEN GLIDENFS_RESTART_NET
glide=$(realpath -e "$1")
disk=$2
adapter_port=$3
port=$4
phase=$5
[[ $phase == first || $phase == second ]] || exit 2
[[ $PWD =~ ^/[a-zA-Z0-9./_-]+/target/persistent\.[[:alnum:]]{8}$ &&
   $disk == "$PWD/$phase/cache.img" && $disk == "$(realpath -e "$disk")" &&
   -f $disk && -O $disk && -x $glide && ! -e $phase/glide.log &&
   ! -L $phase/glide.log ]] || exit 2
for number in "$adapter_port" "$port"; do
    [[ $number =~ ^[1-9][0-9]{3,4}$ ]] && ((number >= 1024 && number <= 65535)) || exit 2
done
[[ $port != "$adapter_port" ]] || exit 2
src=$(dirname "$0")
# shellcheck source=verify/linux/image.sh
source "$src/image.sh"
trap 'exit 1' TERM INT HUP
install -m755 "$src/cache-init" "$root/init"
add_tool "$glide" glidefs
add_tool /usr/bin/curl curl
echo "$phase" >"$root/phase"
printf '%s\n' "$token" >"$root/token"
unset token
build_image virtio_blk ext4
forward="hostfwd=tcp:127.0.0.1:$port-10.0.2.15:10809"
forward+=",guestfwd=tcp:10.0.2.100:9000-cmd:/usr/bin/nc -N -n 127.0.0.1 $adapter_port"
exec 3<&0
env -i PATH="$PATH" qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
    -no-reboot -accel kvm -cpu host -m 1024 -smp 2 \
    -serial stdio -serial "file:$phase/glide.log" -serial "file:$tmp/diagnostics" \
    -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS2 panic=1 quiet' \
    -drive "file=$disk,format=raw,if=virtio,cache=none,discard=ignore" \
    -netdev "user,id=net,restrict=on,$forward" -device virtio-net-pci,netdev=net <&3 &
pid=$!
wait "$pid"
pid=
grep -q '^CACHE_UNMOUNTED' "$tmp/diagnostics"
if grep -Eiq '(EXT4-fs|JBD2).*(warn|error|abort|corrupt|failed)|I/O error|kernel panic' "$tmp/diagnostics"; then
    exit 1
fi
grep -qF 'cache drained and closed' "$phase/glide.log"
grep -qF 'Shutdown complete' "$phase/glide.log"
if grep -Eq 'Drain incomplete|Drain error|Failed to drain|ERROR' "$phase/glide.log"; then
    exit 1
fi
echo STOPPED
