#!/usr/bin/env bash
# Via verify/kerberos.sh only. Use an isolated server guest with a scratch
# ext4 disk for fault injection or a second storage guest for crash tests.
set +x
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/dev/shm
unset LD_LIBRARY_PATH GLIDENFS_RESTART_NET
[[ ( $# == 1 || ( $# == 2 && ( $2 == nfs || $2 == nfs-drained ) ) ) && -f $1 && -x $1 &&
   ${KRB5_KTNAME:-} =~ ^FILE:/dev/shm/glidenfs-kerberos\.[[:alnum:]]{8}/nfs\.keytab$ ]] || exit 2
src=$(dirname "$0")
# shellcheck source=verify/linux/image.sh
source "$src/image.sh"
trap 'exit 1' TERM INT HUP
install -m755 "$src/revoke-init" "$root/init"
install -m600 "${KRB5_KTNAME#FILE:}" "$root/server.keytab"
add_tool "$1" glidenfs
add_tool /usr/bin/setpriv setpriv
add_tool /usr/bin/strace strace
build_image virtio_blk ext4
if [[ $# == 2 ]]; then
    python3 -B "$src/revoke-cut.py" "$kernel" "$tmp/initrd" "$2"
    exit 0
fi
truncate -s 64M "$tmp/ext4"
mkfs.ext4 -q "$tmp/ext4"
env -i PATH="$PATH" timeout 45 qemu-system-x86_64 -nodefaults -no-user-config \
    -display none -monitor none -no-reboot -accel kvm -cpu host -m 256 -smp 2 \
    -serial stdio -nic none -kernel "$kernel" -initrd "$tmp/initrd" \
    -append 'console=ttyS0 panic=1 quiet' -drive "file=$tmp/ext4,format=raw,if=virtio" \
    </dev/null >"$tmp/diagnostics" 2>&1
tr -d '\r' <"$tmp/diagnostics" >"$tmp/console"
grep -qx GLIDENFS_REVOCATION_PASS "$tmp/console"
if grep -Eiq '(EXT4-fs|JBD2).*(warn|error|abort|corrupt|failed)|kernel panic' "$tmp/console"; then exit 1; fi
