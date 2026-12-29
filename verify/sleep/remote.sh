#!/usr/bin/env bash
# On a throwaway machine, as the user of gnfs-aws-run.sh: tools, the release builds, the guest's root disk, then the exam.
#   remote.sh [exam arguments...]   (exam.py --help)
# Needs, not in the repository: kit/{firecracker,vmlinux-x86_64}. GlideFS is the release named below, fetched and checked here.
# Faults: SLEEP_PLANT="early-release late-store accept server-kept-state" also builds, with each patch of faults/, a launcher,
# or a server when the name starts with `server-`.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH=$PATH:/usr/sbin:/sbin DEBIAN_FRONTEND=noninteractive
# The GlideFS the exam runs on: v0.12.6 and later close the S3 circuit breaker again after the store was away.
glidefs_version=v0.12.17
glidefs_sha256=f5343019f107e95b92c89966e6f7f3f9b89e911d8e65af3ccdd9e2488cdde537
sudo shutdown -c 2>/dev/null || true
sudo shutdown -h +110 >/dev/null 2>&1
test -e /dev/kvm || { sudo modprobe kvm_intel 2>/dev/null || sudo modprobe kvm_amd; test -e /dev/kvm; }
{ sudo apt-get update -qq; sudo apt-get install -y -qq debootstrap nfs-common curl iproute2 tcpdump e2fsprogs libclang-dev dmsetup iptables iputils-arping; } >/tmp/apt.log 2>&1 || { tail /tmp/apt.log; exit 1; }
out="$here/out${SLEEP_LABEL:-}"
mkdir -p "$out" "$here/bin"
(cd "$here/../.." && cargo build -q --release -p glidenfs && cargo build -q --release -p glidenfs-sleep-launcher) 2>&1 | tail -5
cp /work/target/release/glidenfs "$here/bin/"
cp /work/target/release/glidenfs-sleep-launcher "$here/bin/launcher"
for plant in ${SLEEP_PLANT:-}; do
  case $plant in
    server-*) package=glidenfs built=glidenfs name=glidenfs-$plant ;;
    *) package=glidenfs-sleep-launcher built=glidenfs-sleep-launcher name=launcher-$plant ;;
  esac
  (cd "$here/../.." && patch -p1 -s <"verify/sleep/faults/$plant.patch" && cargo build -q --release -p $package && cp /work/target/release/$built "$here/bin/$name" && patch -p1 -R -s <"verify/sleep/faults/$plant.patch")
done
curl -fsSL --retry 5 -o "$here/bin/glidefs" "https://github.com/beyondoss/glidefs/releases/download/$glidefs_version/glidefs-linux-ublk-amd64"
echo "$glidefs_sha256  $here/bin/glidefs" | sha256sum -c --quiet -
curl -fsSL --retry 5 -o /tmp/vgw.tgz https://github.com/versity/versitygw/releases/download/v1.12.0/versitygw_v1.12.0_Linux_x86_64.tar.gz
mkdir -p /tmp/vgw && tar -xzf /tmp/vgw.tgz -C /tmp/vgw
sudo install -m755 "$(find /tmp/vgw -type f -name versitygw | head -1)" /usr/local/bin/versitygw
chmod +x "$here/bin/glidefs" "$here/kit/firecracker"
sudo debootstrap --variant=minbase --include=python3-minimal,libpython3-stdlib,nfs-common,mount trixie /var/tmp/root >/tmp/debootstrap.log 2>&1 || { tail /tmp/debootstrap.log; exit 1; }
sudo install -m755 "$here/guest/init.sh" /var/tmp/root/init.sh
sudo install -m644 "$here/guest/guest.py" /var/tmp/root/guest.py
sudo mkdir -p /var/tmp/root/mnt/s /var/tmp/root/mnt/o /srv/sl
# The lent-folder case's holder: this repository's client, static so the guest can run it.
(cd "$here/../.." && RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_DIR=/work/target-co cargo build -q --release -p glidenfs-client --example br_mount --target x86_64-unknown-linux-gnu) 2>&1 | tail -5
sudo install -m755 /work/target-co/x86_64-unknown-linux-gnu/release/examples/br_mount /var/tmp/root/br_mount
sudo cp /var/tmp/root/br_mount /usr/local/bin/br_mount
sudo truncate -s 1G /srv/sl/base.img
sudo mkfs.ext4 -q -F -d /var/tmp/root /srv/sl/base.img
rc=0
sudo SLEEP_LABEL="${SLEEP_LABEL:-}" python3 -I -u "$here/exam.py" "$here" "$@" || rc=$?
sudo chmod -R a+rX "$out"
sudo gzip -9 "$out"/*.pcap "$out"/*.console 2>/dev/null || true
exit $rc
