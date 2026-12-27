#!/usr/bin/env bash
# The `restored` test: a Firecracker guest holds a lent folder and is
# snapshotted; another mount takes the folder after the lease and writes; two
# copies of the snapshot are restored at once, one told it is the one that
# slept and one told nothing. Needs KVM and sudo on a throwaway machine: it
# makes network namespaces and devices and does not tidy after a failure.
#   restored.sh <vmlinux> <firecracker>
set -euo pipefail
kernel=$(realpath "$1") firecracker=$(realpath "$2")
repo=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$repo"
target=${CARGO_TARGET_DIR:-$repo/target}
cargo build -p glidenfs --features fixture
cargo build -p glidenfs-prepare
cargo build -p glidenfs-client --example br_mount
test=$(RUSTFLAGS="-C target-feature=+crt-static" cargo test -p glidenfs-client --test restored --no-run \
  --target x86_64-unknown-linux-gnu 2>&1 | tee /dev/stderr | sed -n 's/.*Executable.*(\(.*\))$/\1/p')
test=$(realpath "$test")
command -v iptables >/dev/null || sudo apt-get install -y -qq iptables >/dev/null
work=$(mktemp -d /var/tmp/restored.XXXXXX)
server="" mounted=""
address=10.200.0.1 port=20490

finish() {
  local status=$?
  set +e
  if [ "$status" != 0 ]; then
    tail -n 30 "$work/server.log" "$work/other.log" 2>/dev/null || true
    for c in "$work"/*/console; do echo "== $c"; tail -n 30 "$c"; done
  fi
  for p in "$work"/*/pid; do [ -e "$p" ] && sudo kill -9 "$(cat "$p")" 2>/dev/null || true; done
  [ -z "$mounted" ] || sudo umount -l "$work/other" 2>/dev/null || true
  [ -z "$server" ] || { sudo kill -CONT -- "-$server"; sudo kill -9 -- "-$server"; } 2>/dev/null || true
  for i in 1 2; do sudo ip netns del "gn$i" 2>/dev/null || true; done
  sudo ip link del gs0 2>/dev/null || true
}
trap finish EXIT

sudo ip link add gs0 type dummy
sudo ip addr add "$address/32" dev gs0
sudo ip link set gs0 up
# Each guest sees the same network, and the server a different peer.
for i in 1 2; do
  in_ns() { sudo ip netns exec "gn$i" "$@"; }
  sudo ip netns add "gn$i"
  sudo ip link add "gv$i" type veth peer name eth0 netns "gn$i"
  sudo ip addr add "10.$i.0.1/24" dev "gv$i"
  sudo ip link set "gv$i" up
  in_ns ip link set lo up
  in_ns ip addr add "10.$i.0.2/24" dev eth0
  in_ns ip link set eth0 up
  in_ns ip route add default via "10.$i.0.1"
  in_ns ip tuntap add tap0 mode tap
  in_ns ip addr add 172.16.0.1/30 dev tap0
  in_ns ip link set tap0 up
  in_ns sysctl -qw net.ipv4.ip_forward=1
  in_ns iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
done

export_dir=$work/export
mkdir -p "$export_dir/v000/d"
printf 'old\n' >"$export_dir/v000/d/f"
(umask 077 && head -c 32 /dev/urandom >"$export_dir/.glidenfs-key" && printf GNFSNEW1 >"$export_dir/.glidenfs-epoch")
sudo chown -R 0:0 "$export_dir"
# It serves while its stdin is open.
mkfifo "$work/server.in"
exec {held}<>"$work/server.in"
sudo setsid env GLIDENFS_FIXTURE_AS_CLAIMED=1 GLIDENFS_FIXTURE_IDS=65536 sh -c 'echo $$ >"$0"; exec "$@"' "$work/server.pid" \
  "$target/debug/glidenfs" --recovery --attested --owners "$address" "$port" "$export_dir" "$address,10.1.0.2,10.2.0.2" \
  <&"$held" >"$work/server.log" 2>&1 &
up=""
for _ in $(seq 300); do (exec 9<>"/dev/tcp/$address/$port") 2>/dev/null && up=1 && break; sleep 0.1; done
[ -n "$up" ] || { echo "the server did not start"; exit 1; }
server=$(cat "$work/server.pid")

mkdir -p "$work"/root/{dev,proc,sys,tmp,var/tmp} "$work"/a "$work"/b "$work"/c
install -m 755 "$test" "$work/root/init"
truncate -s 512M "$work/a/img"
sudo /usr/sbin/mkfs.ext4 -q -F -d "$work/root" "$work/a/img"

declare -A console seen
# Start a firecracker in folder $1 and namespace $2, its console fed by us.
vm() {
  mkfifo "$work/$1/in"
  local fd
  exec {fd}<>"$work/$1/in"
  console[$1]=$fd seen[$1]=0
  (cd "$work/$1" && exec sudo ip netns exec "$2" sh -c 'echo $$ >pid; exec "$@"' sh "$firecracker" --api-sock sock) \
    <&"$fd" >"$work/$1/console" 2>&1 &
  for _ in $(seq 100); do [ -S "$work/$1/sock" ] && return 0; sleep 0.05; done
  echo "no firecracker in $1"; return 1
}
api() { sudo curl -sS --fail-with-body --unix-socket "$work/$1/sock" -X "$2" "http://localhost$3" -H 'Content-Type: application/json' -d "$4"; }
say() { printf '%s\n' "$2" >&"${console[$1]}"; }
# Serve guest $1 until it says a line starting with $2; that line is in `line`.
expect() {
  local vm=$1 want=$2 began=$SECONDS
  while [ $((SECONDS - began)) -lt "${3:-300}" ]; do
    while IFS= read -r line; do
      seen[$vm]=$((seen[$vm] + 1))
      line=${line%$'\r'}
      echo "[$vm] $line"
      case $line in
        "$want"*) return 0 ;;
        @stop) sudo kill -STOP -- "-$server"; say "$vm" ok ;;
        @cont) sudo kill -CONT -- "-$server"; say "$vm" ok ;;
        "GUEST EXIT"*) return 1 ;;
      esac
    done < <(sudo head -n "$(sudo cat "$work/$vm/console" | wc -l)" "$work/$vm/console" | tail -n "+$((seen[$vm] + 1))")
    sleep 0.05
  done
  echo "[$vm] never said $want"; return 1
}

vm a gn1
api a PUT /boot-source "{\"kernel_image_path\":\"$kernel\",\"boot_args\":\"console=ttyS0 reboot=k panic=-1 pci=off root=/dev/vda rw init=/init quiet ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off SERVER=$address:$port\"}"
api a PUT /drives/root '{"drive_id":"root","path_on_host":"img","is_root_device":true,"is_read_only":false}'
api a PUT /network-interfaces/eth0 '{"iface_id":"eth0","host_dev_name":"tap0"}'
api a PUT /machine-config '{"vcpu_count":4,"mem_size_mib":1024}'
api a PUT /actions '{"action_type":"InstanceStart"}'
expect a @held 900
api a PATCH /vm '{"state":"Paused"}'
api a PUT /snapshot/create '{"snapshot_type":"Full","snapshot_path":"../snap","mem_file_path":"../mem"}'
sudo kill -9 "$(sudo cat "$work/a/pid")"
sudo cp "$work/a/img" "$work/b/img"
sudo cp "$work/a/img" "$work/c/img"

echo "== the lease passes, and another mount writes"
sleep 100
mkdir "$work/other"
sudo "$target/debug/examples/br_mount" "$work/other" "$work/ring-other" "$address:$port" v000 >"$work/other.log" 2>&1 &
for _ in $(seq 300); do mountpoint -q "$work/other" && break; sleep 0.1; done
mounted=1
printf 'written by the other mount\n' | sudo timeout 200 tee "$work/other/d/f" >/dev/null
sudo timeout 200 sync "$work/other/d/f"
[ "$(sudo cat "$export_dir/v000/d/f")" = "written by the other mount" ]
sudo umount "$work/other"
mounted=""

echo "== two restores at once, the server stopped"
sudo kill -STOP -- "-$server"
vm b gn1
vm c gn2
load='{"snapshot_path":"../snap","mem_backend":{"backend_type":"File","backend_path":"../mem"},"resume_vm":true}'
api b PUT /snapshot/load "$load" &
first=$!
api c PUT /snapshot/load "$load"
wait "$first"
failed=0
expect b @early 120
b_early=$line
expect c @early 120
c_early=$line
say b same
say c none
sudo kill -CONT -- "-$server"
for vm in b c; do expect "$vm" "GUEST EXIT" 300; [ "$line" = "GUEST EXIT 0" ] || failed=1; done
echo "one told it slept: $b_early"
echo "one told nothing: $c_early"
# At most one goes on as the old owner: the one told nothing never does.
sudo grep -a "taken for a copy" "$work/c/console" || { echo "the copy with no word never took itself for one"; failed=1; }
! sudo grep -a "taken for a copy" "$work/b/console" || { echo "the word was not taken"; failed=1; }
[ "$failed" = 0 ] || { echo "RESTORED FAILED"; exit 1; }
echo "RESTORED PASSED"
