#!/bin/sh
# A volume root is the root directory of an ext4 file system of its own.
#   ext4root.sh DIR [SIZE]   mount one on DIR, from the sparse image DIR.img,
#                            unless DIR is a mount point already
#   ext4root.sh -u DIR...    detach everything mounted at or below each DIR
# Root only, on a machine that is thrown away afterwards.
set -e
if [ "$1" = -u ]; then
    shift
    for dir in "$@"; do
        awk -v d="$dir" '$5 == d || index($5, d "/") == 1 { print $5 }' /proc/self/mountinfo |
            sort -r | xargs -r umount -l
    done
    exit 0
fi
mountpoint -q "$1" && exit 0
mkdir -p "$1"
truncate -s "${2:-256M}" "$1.img"
mkfs.ext4 -q -F "$1.img"
dev=$(losetup -f --show --direct-io=on "$1.img")
[ "$(cat /sys/block/${dev#/dev/}/loop/dio)" = 1 ] || { echo "no direct-io on $dev" >&2; exit 1; }
mount "$dev" "$1"
losetup -d "$dev"
rmdir "$1/lost+found"
