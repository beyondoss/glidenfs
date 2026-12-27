#!/usr/bin/env bash
# A copy of the parity server script with lending on. Root, throwaway machine.
#   server.sh start nfsd|owners BINDIR CLIENT_IP IP | stop
set -uo pipefail
data=/data/real
here=$(cd "$(dirname "$0")" && pwd)
stop() {
  exportfs -ua 2>/dev/null; systemctl stop nfs-server 2>/dev/null
  pkill -x glidenfs-prepare 2>/dev/null; pkill -x glidenfs 2>/dev/null
  for _ in $(seq 100); do pgrep -x 'glidenfs|glidenfs-prepar' >/dev/null || break; sleep 0.2; done
  umount -l $data/e1 2>/dev/null
}
[ "$1" = stop ] && { stop; exit 0; }
kind=$2 bin=$3 client=$4 ip=$5
stop
rm -rf $data /var/lib/glidenfs; mkdir -p $data; chmod 755 /data $data
root=$data/e1
sh "$here/ext4root.sh" $root 32G || exit 1
mkdir -p $root/v000; chmod 755 $root/v000
if [ "$kind" = nfsd ]; then
  mkdir -p /etc/nfs.conf.d
  printf '[mountd]\nmanage-gids=n\n' >/etc/nfs.conf.d/real.conf
  printf '[nfsd]\nthreads=128\n' >/etc/nfs.conf.d/threads.conf
  systemctl restart nfs-mountd 2>/dev/null
  echo "$root/v000 $client(rw,sync,no_root_squash,no_subtree_check,fsid=101)" >/etc/exports
  sysctl -q -w fs.leases-enable=1
  systemctl start nfs-server && exportfs -ra
  exit
fi
mkdir -p $root/private; chmod 700 $root $root/private
head -c 32 /dev/urandom >$root/private/.glidenfs-key
printf GNFSNEW1 >$root/private/.glidenfs-epoch
chmod 600 $root/private/.glidenfs-key $root/private/.glidenfs-epoch
chown -R 4294967294:4294967294 $root/private
echo "+cpu +io +memory +pids" >/sys/fs/cgroup/cgroup.subtree_control || exit 1
cg=/sys/fs/cgroup/gnfs-real; mkdir -p $cg/supervisor
ulimit -n 65536; rm -f /var/tmp/glide.out
nohup sh -c 'echo $$ >"$0/supervisor/cgroup.procs" && exec "$@"' $cg \
  "$bin/glidenfs-prepare" --user 5000:5000 --cgroup $cg --export "$ip" 2049 $root "$client" 268435456 \
  -- "$bin/glidenfs" --cgroup $cg 8589934592 1280 --recovery --attested --owners \
  </dev/null >/var/tmp/glide.out 2>/var/tmp/glide.err &
for _ in $(seq 100); do grep -qx READY /var/tmp/glide.out && exit 0; sleep 0.2; done
cat /var/tmp/glide.err; exit 1
