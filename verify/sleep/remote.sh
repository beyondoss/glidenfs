#!/usr/bin/env bash
# On a throwaway machine, as the user of gnfs-aws-run.sh: tools, the release builds, the guest's root disk, then the exam.
#   remote.sh [exam arguments...]   (exam.py --help)
# Needs, not in the repository: bin/glidefs-linux-ublk-amd64 with bin/checksums.txt, kit/{firecracker,vmlinux-x86_64}.
# Faults: SLEEP_PLANT="early-release late-store accept" also builds a launcher with each patch of faults/.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH=$PATH:/usr/sbin:/sbin DEBIAN_FRONTEND=noninteractive
sudo shutdown -c 2>/dev/null || true
sudo shutdown -h +110 >/dev/null 2>&1
test -e /dev/kvm || { sudo modprobe kvm_intel 2>/dev/null || sudo modprobe kvm_amd; test -e /dev/kvm; }
{ sudo apt-get update -qq; sudo apt-get install -y -qq debootstrap nfs-common curl iproute2 tcpdump e2fsprogs libclang-dev dmsetup krb5-user krb5-kdc krb5-admin-server libkrb5-dev iptables iputils-arping; } >/tmp/apt.log 2>&1 || { tail /tmp/apt.log; exit 1; }
out="$here/out${SLEEP_LABEL:-}"
mkdir -p "$out"
(cd "$here/../.." && cargo build -q --release -p glidenfs --features krb5i && cp /work/target/release/glidenfs "$here/bin/glidenfs-krb5") 2>&1 | tail -5
(cd "$here/../.." && cargo build -q --release -p glidenfs && cargo build -q --release -p glidenfs-prepare && cargo build -q --release -p glidenfs-sleep-launcher) 2>&1 | tail -5
cp /work/target/release/glidenfs /work/target/release/glidenfs-prepare "$here/bin/"
cp /work/target/release/glidenfs-sleep-launcher "$here/bin/launcher"
for plant in ${SLEEP_PLANT:-}; do
  (cd "$here/../.." && patch -p1 -s <"verify/sleep/faults/$plant.patch" && cargo build -q --release -p glidenfs-sleep-launcher && cp /work/target/release/glidenfs-sleep-launcher "$here/bin/launcher-$plant" && patch -p1 -R -s <"verify/sleep/faults/$plant.patch")
done
(cd "$here/bin" && grep ' glidefs-linux-ublk-amd64$' checksums.txt | sha256sum -c --quiet -)
cp "$here/bin/glidefs-linux-ublk-amd64" "$here/bin/glidefs"
curl -fsSL --retry 5 -o /tmp/vgw.tgz https://github.com/versity/versitygw/releases/download/v1.12.0/versitygw_v1.12.0_Linux_x86_64.tar.gz
mkdir -p /tmp/vgw && tar -xzf /tmp/vgw.tgz -C /tmp/vgw
sudo install -m755 "$(find /tmp/vgw -type f -name versitygw | head -1)" /usr/local/bin/versitygw
chmod +x "$here/bin/glidefs" "$here/kit/firecracker"
sudo debootstrap --variant=minbase --include=python3-minimal,libpython3-stdlib,nfs-common,mount trixie /var/tmp/root >/tmp/debootstrap.log 2>&1 || { tail /tmp/debootstrap.log; exit 1; }
sudo install -m755 "$here/guest/init.sh" /var/tmp/root/init.sh
sudo install -m644 "$here/guest/guest.py" /var/tmp/root/guest.py
sudo mkdir -p /var/tmp/root/mnt/s /var/tmp/root/mnt/o /srv/sl
# The lent-folder case's holder: this repository's client, not yet on main, built from the archive beside this script.
if [ -f "$here/client-owned.tar" ]; then
  mkdir -p /tmp/co && tar -xf "$here/client-owned.tar" -C /tmp/co
  (cd /tmp/co && RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_DIR=/work/target-co cargo build -q --release -p glidenfs-client --example br_mount --target x86_64-unknown-linux-gnu) 2>&1 | tail -5
  sudo install -m755 /work/target-co/x86_64-unknown-linux-gnu/release/examples/br_mount /var/tmp/root/br_mount
  sudo cp /var/tmp/root/br_mount /usr/local/bin/br_mount
fi
sudo truncate -s 1G /srv/sl/base.img
sudo mkfs.ext4 -q -F -d /var/tmp/root /srv/sl/base.img
rc=0
sudo SLEEP_LABEL="${SLEEP_LABEL:-}" python3 -I -u "$here/exam.py" "$here" "$@" || rc=$?
sudo chmod -R a+rX "$out"
sudo gzip -9 "$out"/*.pcap "$out"/*.console 2>/dev/null || true
exit $rc
