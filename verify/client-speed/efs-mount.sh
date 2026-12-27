#!/usr/bin/env bash
# On the server, as root: efs-mount.sh IP. The EFS file system at /mnt/efs with
# nothing kept, to hold its tree against the guest's, and an empty v000 in it.
set -euo pipefail
mkdir -p /mnt/efs
mountpoint -q /mnt/efs || mount -t nfs4 -o nfsvers=4.1,hard,noac,lookupcache=none,noresvport "$1:/" /mnt/efs
rm -rf /mnt/efs/v000
mkdir -m 755 /mnt/efs/v000
