#!/usr/bin/env bash
# Disposable GlideFS VM. Its single disk is a dedicated, preallocated cache.
set +x
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/dev/shm
[[ $# == 6 && $6 =~ ^[01]$ && ${GLIDENFS_TEST_TOKEN:-} =~ ^[a-f0-9]{48}$ ]] || exit 2
token=$GLIDENFS_TEST_TOKEN
unset GLIDENFS_TEST_TOKEN GLIDENFS_RESTART_NET
glide=$(realpath -e "$1")
disk=$2
adapter_port=$3
port=$4
phase=$5
case $phase in
    first|second) image=$phase ;;
    replay|journal) image=first ;;
    *) exit 2 ;;
esac
[[ $PWD =~ ^/[a-zA-Z0-9./_-]+/target/persistent\.[[:alnum:]]{8}$ &&
   -d $phase && ! -L $phase &&
   $disk == "$PWD/$image/cache.img" && $disk == "$(realpath -e "$disk")" &&
   -f $disk && -O $disk && -x $glide && ! -e $phase/glide.log &&
   ! -L $phase/glide.log ]] || exit 2
for number in "$adapter_port" "$port"; do
    [[ $number =~ ^[1-9][0-9]{3,4}$ ]] && ((number >= 1024 && number <= 65535)) || exit 2
done
[[ $port != "$adapter_port" ]] || exit 2
src=$(dirname "$0")
# shellcheck source=verify/linux/image.sh
source "$src/image.sh"
# A paused guest cannot process TERM or run its internal watchdog.
# The controller's death also signals this wrapper, even during a hold.
abort_guest() {
    if [[ -n $pid ]]; then
        kill -KILL "$pid" 2>/dev/null || true
    fi
    exit 1
}
trap abort_guest TERM INT HUP
install -m755 "$src/cache-init" "$root/init"
add_tool "$glide" glidefs
add_tool /usr/bin/curl curl
if [[ $phase == replay || $phase == journal ]]; then add_tool /usr/sbin/dumpe2fs dumpe2fs; fi
if [[ $phase == replay && $6 == 1 ]]; then touch "$root/stale-pid"; fi
echo "$phase" >"$root/phase"
printf '%s\n' "$token" >"$root/token"
unset token
build_image virtio_blk ext4
forward="hostfwd=tcp:127.0.0.1:$port-10.0.2.15:10809"
forward+=",guestfwd=tcp:10.0.2.100:9000-cmd:/usr/bin/nc -N -n 127.0.0.1 $adapter_port"
exec 3<&0
env -i PATH="$PATH" setpriv --pdeathsig KILL qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
    -no-reboot -accel kvm -cpu host -m 1024 -smp 2 \
    -serial stdio -serial "file:$phase/glide.log" -serial "file:$tmp/diagnostics" \
    -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS2 panic=1 quiet' \
    -drive "file=$disk,format=raw,if=virtio,cache=none,discard=ignore" \
    -netdev "user,id=net,restrict=on,$forward" -device virtio-net-pci,netdev=net <&3 &
pid=$!
status=0
wait "$pid" || status=$?
pid=
[[ -s $tmp/diagnostics ]]
if grep -Eiq '(EXT4-fs|JBD2).*(warn|error|abort|corrupt|failed)|I/O error|kernel panic|Cache guest failed' "$tmp/diagnostics"; then
    exit 1
fi
if [[ $phase == journal ]]; then
    [[ $status == 137 && -f $phase/glide.log && ! -s $phase/glide.log ]]
    grep -qx JOURNAL_READY "$phase/serial.log"
    exit 137
fi
[[ -s $phase/glide.log ]]
if grep -Eq 'Drain incomplete|Drain error|Failed to drain|Shutdown drain failed|ERROR|glidefs::failloud|metadata store unreachable|durability weakened|WAL replay failed' "$phase/glide.log"; then
    echo "GlideFS reported a storage error during $phase" >&2
    exit 1
fi
# Only the first VM may be cut while running GlideFS.
if [[ $phase == first && $status == 137 ]]; then
    grep -Eq '^Holder API HTTP (200|201)' "$tmp/diagnostics"
    if grep -q '^CACHE_UNMOUNTED' "$tmp/diagnostics" || grep -qF 'Shutdown complete' "$phase/glide.log"; then
        exit 1
    fi
    exit 137
fi
(( status == 0 )) || exit 1
grep -q '^CACHE_UNMOUNTED' "$tmp/diagnostics"
grep -qF 'cache drained and closed' "$phase/glide.log"
grep -qF 'Shutdown complete' "$phase/glide.log"
echo STOPPED
