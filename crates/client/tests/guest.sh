#!/usr/bin/env bash
# Run the `cache` test as PID 1 of a Firecracker guest, on the kernel sandboxes
# run (6.1). Needs KVM and sudo. Arguments after the two paths go on the kernel
# command line, which hands `KEY=value` to init as environment.
#   guest.sh <vmlinux> <firecracker> [GNFS_RULE=wb|ids|push]
set -euo pipefail
kernel=$(realpath "$1") firecracker=$(realpath "$2")
shift 2
repo=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$repo"
test=$(RUSTFLAGS="-C target-feature=+crt-static" cargo test -p glidenfs-client --test cache --no-run \
  --target x86_64-unknown-linux-gnu 2>&1 | tee /dev/stderr | sed -n 's/.*Executable.*(\(.*\))$/\1/p')
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
mkdir "$work"/root "$work"/root/{dev,proc,sys,tmp}
install -m 755 "$test" "$work/root/init"
truncate -s 256M "$work/img"
/usr/sbin/mkfs.ext4 -q -F -d "$work/root" "$work/img"
cat >"$work/vm.json" <<JSON
{"boot-source": {"kernel_image_path": "$kernel",
   "boot_args": "console=ttyS0 reboot=k panic=-1 pci=off root=/dev/vda ro init=/init quiet $*"},
 "drives": [{"drive_id": "root", "path_on_host": "$work/img", "is_root_device": true, "is_read_only": true}],
 "machine-config": {"vcpu_count": 4, "mem_size_mib": 2048}}
JSON
sudo timeout 900 "$firecracker" --no-api --config-file "$work/vm.json" </dev/null | tee "$work/console"
grep -aq "GUEST EXIT 0" "$work/console"
