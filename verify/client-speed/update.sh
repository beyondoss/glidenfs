#!/usr/bin/env bash
# From the workstation, after setup.sh: rebuild this checkout on the server and
# put the new server, client and scripts in place on both machines.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd); R=$here/rig.sh
cd "$repo"
git ls-files -z | tar --null -T - -cf - | $R on server 'rm -rf ~/src && mkdir ~/src && tar -C ~/src -xf -'
# The files' times are the commit's: touch them, or cargo keeps the old build.
$R on server 'cd ~/src && find . -name "*.rs" -exec touch {} + && . ~/.cargo/env && export CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_TARGET_DIR=/data/build/tgt &&
  cargo build -q --release --locked -p glidenfs && cargo build -q --release --locked -p glidenfs-prepare &&
  cargo build -q --release --locked -p glidenfs-client --example br_mount &&
  sudo cp /data/build/tgt/release/glidenfs /data/build/tgt/release/glidenfs-prepare /opt/br/ &&
  sudo cp verify/client-speed/server.sh verify/client-speed/cap.sh verify/client-speed/wire.py /root/cs/ && sha256sum /data/build/tgt/release/glidenfs /data/build/tgt/release/examples/br_mount'
$R on server 'sudo cat /data/build/tgt/release/examples/br_mount' | $R on client 'sudo sh -c "cat >/root/cs/br_mount && chmod 755 /root/cs/br_mount"'
tar -C "$here" -cf - . | $R on client 'sudo tar --no-same-owner -C /root/cs -xf -'
$R on client 'sudo sh -c "mount -o loop /nvme/root.img /mnt && install -m755 /root/cs/guest.sh /mnt/init && install -m755 /root/cs/br_mount /mnt/srv/br_mount && cp /root/cs/manifest.py /root/cs/sqlite_load.py /root/cs/meta.py /mnt/srv/speed/ && umount /mnt && echo IMAGE-UPDATED"'
