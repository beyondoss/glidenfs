#!/usr/bin/env bash
# From the workstation, after rig.sh up: build on the server, set up both ends.
#   setup.sh VMLINUX
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd); R=$here/rig.sh
. "$here/table.conf" # M3_SIDES: whether the counters client is built
EV=${RIG:-$HOME/.cache/tmp/gnfs-v/thin/br-rig}
. $EV/server; S=$PRIV; . $EV/client; C=$PRIV
cd "$repo"
git ls-files -z | tar --null -T - -cf - | $R on server 'mkdir -p ~/src && tar -C ~/src -xf -'
$R on server 'sudo sh -c "{ mountpoint -q /data || { mkfs.ext4 -q -F /dev/nvme1n1 && mkdir -p /data && mount /dev/nvme1n1 /data; }; } && chmod 755 /data && mkdir -p /data/build && chown admin /data/build && apt-get update -qq >/dev/null && apt-get install -y -qq tcpdump >/dev/null"
  cd ~/src && . ~/.cargo/env && export CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_TARGET_DIR=/data/build/tgt &&
  cargo build -q --release --locked -p glidenfs && cargo build -q --release --locked -p glidenfs-prepare &&
  cargo build -q --release --locked -p glidenfs-client --example br_mount --example br_null &&
  sudo mkdir -p /opt/br /root/cs && sudo cp /data/build/tgt/release/examples/br_mount /opt/br/br_mount && sudo cp /data/build/tgt/release/examples/br_null /opt/br/br_null &&
  sudo mkdir -p /opt/br /root/cs && sudo cp /data/build/tgt/release/glidenfs /data/build/tgt/release/glidenfs-prepare /opt/br/ &&
  sudo cp verify/client-speed/server.sh verify/client-speed/efs-mount.sh verify/client-speed/ext4root.sh verify/client-speed/cap.sh verify/client-speed/wire.py /root/cs/ && sudo cp verify/client-speed/manifest.py /root/ && echo SERVER-BUILT'
bins="br_mount br_null"
if [ -n "$M3_SIDES" ]; then
  bins="$bins br_mount_m3"
  $R on server 'rm -rf ~/m3 && cp -r ~/src ~/m3 && python3 -I ~/m3/verify/client-speed/m3.py ~/m3 &&
    cd ~/m3 && . ~/.cargo/env && CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_TARGET_DIR=/data/build/tgt-m3 cargo build -q --release --locked -p glidenfs-client --example br_mount &&
    sudo cp /data/build/tgt-m3/release/examples/br_mount /opt/br/br_mount_m3 && echo M3-BUILT'
fi
$R on client 'sudo sh -c "set -e; printf \"label: gpt\n,120G\n,200G\n\" | sfdisk -q /dev/nvme1n1; udevadm settle; mkfs.ext4 -q -F /dev/nvme1n1p1; mkdir -p /nvme; mount /dev/nvme1n1p1 /nvme; mkdir -p /root/.ssh /root/cs; ssh-keygen -qt ed25519 -N \"\" -f /root/.ssh/br; cd /nvme; curl -fsSL https://github.com/firecracker-microvm/firecracker/releases/download/v1.16.1/firecracker-v1.16.1-x86_64.tgz | tar -xz; cp release-v1.16.1-x86_64/firecracker-v1.16.1-x86_64 firecracker"'
$R on client 'sudo cat /root/.ssh/br.pub' | $R on server 'sudo sh -c "mkdir -p /root/.ssh && cat >>/root/.ssh/authorized_keys && chmod 700 /root/.ssh"'
$R on client 'sudo tee /nvme/vmlinux >/dev/null' <"$1"
for bin in $bins; do
  $R on server "sudo cat /opt/br/$bin" | $R on client "sudo sh -c 'cat >/root/cs/$bin && chmod 755 /root/cs/$bin'"
done
tar -C "$here" -cf - . | $R on client 'sudo tar --no-same-owner -C /root/cs -xf -'
printf 'SERVER=%s\nCLIENT=%s\nDATA=/dev/nvme1n1p2\n' $S $C | $R on client 'sudo tee /root/br.env >/dev/null'
$R on client "sudo SLIM=${SLIM:-} bash /root/cs/image.sh /root/cs/br_mount /root/.ssh/br 2>&1 | tail -3"
