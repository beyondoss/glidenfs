#!/usr/bin/env bash
# On the machine: tools, the server's release build, the guest's root file system, then chain.py. usage: remote.sh smoke|full
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH=$PATH:/usr/sbin:/sbin DEBIAN_FRONTEND=noninteractive
sudo shutdown -c 2>/dev/null || true
sudo shutdown -h +170 >/dev/null 2>&1
test -e /dev/kvm || { sudo modprobe kvm_intel && test -e /dev/kvm; }
{ sudo apt-get update -qq; sudo apt-get install -y -qq debootstrap nfs-common curl iproute2 tcpdump e2fsprogs libclang-dev strace; } >/tmp/apt.log 2>&1 || { tail /tmp/apt.log; exit 1; }
(cd "$here/../.." && cargo build -q --release -p glidenfs && cargo build -q --release -p glidenfs-prepare) 2>&1 | tail -5
cp /work/target/release/glidenfs /work/target/release/glidenfs-prepare "$here/bin/"
curl -fsSL --retry 5 -o /tmp/vgw.tgz https://github.com/versity/versitygw/releases/download/v1.12.0/versitygw_v1.12.0_Linux_x86_64.tar.gz
mkdir -p /tmp/vgw && tar -xzf /tmp/vgw.tgz -C /tmp/vgw
sudo install -m755 "$(find /tmp/vgw -type f -name versitygw | head -1)" /usr/local/bin/versitygw
(cd "$here/bin" && grep ' glidefs-linux-ublk-amd64$' checksums.txt | sha256sum -c --quiet -)
chmod +x "$here/bin/glidefs-linux-ublk-amd64" "$here/kit/firecracker"
sudo debootstrap --variant=minbase --include=python3-minimal,libpython3-stdlib,nfs-common,mount trixie /var/tmp/root >/tmp/debootstrap.log 2>&1 || { tail /tmp/debootstrap.log; exit 1; }
sudo install -m755 "$here/guest/init.sh" /var/tmp/root/init.sh
sudo install -m644 "$here/guest/guest.py" /var/tmp/root/guest.py
sudo mkdir -p /var/tmp/root/mnt/s /srv/sl
sudo truncate -s 1G /srv/sl/base.img
sudo mkfs.ext4 -q -F -d /var/tmp/root /srv/sl/base.img
mkdir -p "$here/out"
rc=0
script=chain.py; [ "$1" != extra ] || script=extra.py; [ "$1" != mount ] || script=mount.py
[ "$1" != real ] || { script=real.py; sudo apt-get install -y -q python3-boto3 >/dev/null; }
sudo env GNFS_REAL="${GNFS_REAL:-}" python3 -I -u "$here/$script" "$1" "$here" || rc=$?
sudo chmod -R a+rX "$here/out"
sudo gzip -9 "$here"/out/*.pcap "$here"/out/*.console 2>/dev/null || true
exit $rc
