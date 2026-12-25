#!/usr/bin/env bash
# From the workstation, after `rig.sh one m ...`: one machine holds the server
# and both clients (these suites check behaviour, not speed). Takes the
# binaries already in $E/bins.tar, else builds them there, and restores the
# results held, so that a suite goes on where a reclaimed machine stopped.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd); R=$here/rig.sh
E=$HOME/.cache/tmp/gnfs-v/eh; . $HOME/.cache/tmp/builder-pool/pool-lib.sh
cd "$repo"
if [ ! -s $E/bins.tar ]; then
  git ls-files -co --exclude-standard -z | tar --null -T - -cf - | $R on m 'mkdir -p ~/src && tar -C ~/src -xf -' || exit 1
  $R on m 'bash ~/src/verify/client-suites/build.sh' >$E/logs/build.log 2>&1 || { tail -20 $E/logs/build.log; exit 1; }
  $R on m 'tar -C ~/bin -cf - .' >$E/bins.tar || exit 1
fi
. $E/pairs/m
eni=$(pq ec2 describe-instances --instance-ids $IID --query 'Reservations[0].Instances[0].NetworkInterfaces[0].NetworkInterfaceId')
S2=$(pq ec2 assign-private-ip-addresses --network-interface-id $eni --secondary-private-ip-address-count 1 --query 'AssignedPrivateIpAddresses[0].PrivateIpAddress')
push() {
  tar -C $here/real -cf - . | $R on m 'sudo mkdir -p /opt/real/scripts /opt/eh && sudo tar --no-same-owner -C /opt/real/scripts -xf -'
  $R on m 'sudo tee /opt/real/ext4root.sh >/dev/null' <$here/ext4root.sh
  $R on m 'sudo tee /opt/real/scripts/server.sh >/dev/null' <$here/server.sh
  tar -C $here -cf - common.sh cthon.sh x.sh lists.sh real.sh sample.sh two.sh two.py mount.fuse.glidenfs | $R on m 'sudo tar --no-same-owner -C /opt/eh -xf - && sudo install -m755 /opt/eh/mount.fuse.glidenfs /sbin/'
}
push
$R on m 'mkdir -p ~/bin && tar -C ~/bin -xf - && sudo mkdir -p /opt/real/green && sudo install -m755 ~/bin/glidenfs ~/bin/glidenfs-prepare /opt/real/green/ && sudo install -m755 ~/bin/eh_mount ~/bin/eh_mount_scr /opt/eh/' <$E/bins.tar
$R on m "sudo bash -s $PRIV $S2" <<'R'
dev=$(ip -4 -o route get 1.1.1.1 | sed 's/.* dev \([^ ]*\).*/\1/')
ip addr add $2/32 dev $dev || true
systemctl stop nfs-server 2>/dev/null
# No disk of its own: the servers' volumes are loop files on the root disk.
mkdir -p /data; chmod 755 /data
mkdir -p /root/.ssh /var/tmp/eh
[ -e /root/.ssh/id_ed25519 ] || ssh-keygen -qt ed25519 -N "" -f /root/.ssh/id_ed25519
cat /root/.ssh/id_ed25519.pub >>/root/.ssh/authorized_keys
ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new $1 true && echo SELF-SSH
printf 'SERVER=%s\nSERVER2=%s\nCLIENT=%s,%s\nOTHER=%s\nBINDIR=/opt/real/green\n' $1 $2 $1 $2 $1 >/root/real.env
echo SERVER-OK $(uname -r) $(nproc); df -h /data | tail -1
R
# Held results go back; "server-up" stays off, so each suite starts a server.
if [ -d $E/keep/root/results ]; then
  tar -C $E/keep/root -cf - results | $R on m 'sudo tar --no-same-owner -C /root -xf - && sudo find /root/results -name server-up -delete'
fi
$R on m 'sudo bash -s' >$E/logs/base.log 2>&1 <<'R'
set -e
export DEBIAN_FRONTEND=noninteractive
bash /opt/real/scripts/client-setup.sh xfstests >/var/tmp/setup-xfs.log 2>&1 || { tail -20 /var/tmp/setup-xfs.log; exit 1; }
apt-get install -y -qq libtirpc-dev time fio rsync psmisc nfs-common >/dev/null
bash /opt/eh/lists.sh >/root/auto.list
bash /opt/eh/sample.sh start
echo XFS-READY
R
tail -3 $E/logs/base.log
