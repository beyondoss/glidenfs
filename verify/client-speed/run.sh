#!/usr/bin/env bash
# On the client machine, as root: run.sh TRIALS_FROM TRIALS_TO [SIDES] [LOADS]
# A fresh server and a fresh guest boot for every side of every trial, the
# sides alternated. /root/br.env gives SERVER, CLIENT, DATA (the guest's data
# disk, a real partition; EFS_IP for side E). Results in /root/br/. Side M<MiB>
# is the client built with m3.py's counters, in a guest of that size.
set -uo pipefail
. /root/br.env
from=$1 to=$2 sides=${3:-"A B C D"} loads=${4:-git,npm,untar,cargo,sqlite,meta,seq,lost,hand}
out=/root/br; mkdir -p $out
remote() { ssh -i /root/.ssh/br -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$SERVER "$@"; }
dev=$(ip -4 -o route get 1.1.1.1 | sed 's/.* dev \([^ ]*\).*/\1/')
if ! ip link show tap0 >/dev/null 2>&1; then
  ip tuntap add tap0 mode tap; ip addr add 172.16.0.1/30 dev tap0; ip link set tap0 up
  sysctl -q -w net.ipv4.ip_forward=1
  iptables -t nat -A POSTROUTING -s 172.16.0.0/30 -o $dev -j MASQUERADE
fi
for t in $(seq $from $to); do
  # Each trial starts one side later, so no side always follows the same one.
  order=$(echo $sides | awk -v t=$t '{for(i=0;i<NF;i++) printf "%s ", $(((i+t-1)%NF)+1)}')
  for side in $order; do
    case $side in
      B|C|S|X|M*) remote bash /root/cs/server.sh start owners /opt/br $CLIENT $SERVER >>$out/server.log 2>&1 || { echo "server start failed $side"; continue; } ;;
      D) remote bash /root/cs/server.sh start nfsd /opt/br $CLIENT $SERVER >>$out/server.log 2>&1 || { echo "server start failed $side"; continue; } ;;
      E) remote "bash /root/cs/server.sh stop; bash /root/cs/efs-mount.sh $EFS_IP" >>$out/server.log 2>&1 || { echo "server start failed $side"; continue; } ;;
    esac
    case $side in M*) mem=${side#M} ;; *) mem=8192 ;; esac
    cat >$out/vm.json <<J
{"boot-source": {"kernel_image_path": "/nvme/vmlinux",
  "boot_args": "console=ttyS0 reboot=k panic=-1 pci=off root=/dev/vda rw init=/init quiet loglevel=3 SIDE=$side SERVER=$SERVER CLIENT=$CLIENT TRIAL=$t LOADS=$loads EFS_IP=${EFS_IP:-}"},
 "drives": [{"drive_id": "root", "path_on_host": "/nvme/root.img", "is_root_device": true, "is_read_only": false, "cache_type": "Writeback"},
            {"drive_id": "data", "path_on_host": "$DATA", "is_root_device": false, "is_read_only": false, "cache_type": "Writeback"}],
 "network-interfaces": [{"iface_id": "eth0", "host_dev_name": "tap0"}],
 "machine-config": {"vcpu_count": 4, "mem_size_mib": $mem}}
J
    sync; echo 3 >/proc/sys/vm/drop_caches
    echo "== $(date -u +%T) trial $t side $side"
    timeout 1500 /nvme/firecracker --no-api --config-file $out/vm.json </dev/null >$out/console-$t-$side.log 2>&1
    grep -a -E '^(R|OPS|WIRE|SAME|DIFFER|CLIENTLOG|GUEST|STRACE)' $out/console-$t-$side.log | tr -d '\r' >$out/result-$t-$side.tsv
    grep -a -E '^(GUEST-FAIL|DIFFER)' $out/result-$t-$side.tsv | head -5
    grep -aq GUEST-DONE $out/result-$t-$side.tsv || echo "NOT DONE $t $side"
    case $side in B|C|S|X|M*) remote 'grep -a -E "ERROR|WARN|panic" /var/tmp/glide.err | head -20' >$out/server-$t-$side.err ;; esac
    grep -aq '^DIFFER' $out/result-$t-$side.tsv && { echo STOP-DIFFER; exit 1; }
  done
done
remote bash /root/cs/server.sh stop
echo RUN-DONE
