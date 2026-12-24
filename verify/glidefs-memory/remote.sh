#!/usr/bin/env bash
# On the machine: tools, then run.py. usage: remote.sh smoke|full|rest|sizes
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
sudo shutdown -c 2>/dev/null || true
sudo shutdown -h +150 >/dev/null 2>&1
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fio e2fsprogs >/dev/null
curl -fsSL --retry 5 -o /tmp/vgw.tgz https://github.com/versity/versitygw/releases/download/v1.12.0/versitygw_v1.12.0_Linux_x86_64.tar.gz
mkdir -p /tmp/vgw && tar -xzf /tmp/vgw.tgz -C /tmp/vgw
sudo install -m755 "$(find /tmp/vgw -type f -name versitygw | head -1)" /usr/local/bin/versitygw
(cd "$here/bin" && grep ' glidefs-linux-ublk-amd64$' checksums.txt | sha256sum -c --quiet -)
chmod +x "$here/bin/glidefs-linux-ublk-amd64"
sudo mkdir -p /work/gm "$here/out/$1"
rc=0
sudo python3 -I "$here/run.py" "$1" "$here/bin/glidefs-linux-ublk-amd64" "$here/out/$1" || rc=$?
# the allocator tables are at the end of each daemon log; keep them, and drop nothing else
sudo chmod -R a+rX "$here/out"
sudo gzip -9 "$here/out/$1"/smaps-* "$here/out/$1"/slabinfo-* "$here/out/$1"/live-* 2>/dev/null || true
exit $rc
