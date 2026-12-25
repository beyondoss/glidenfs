#!/bin/bash
# PID 1 of the measuring guest. The kernel command line gives SIDE (A local
# ext4, B our client, C stock client on our server, D stock client on nfsd),
# SERVER (address), TRIAL and LOADS. Results go to the console as lines
# "R<tab>side<tab>trial<tab>name<tab>value<tab>unit".
export PATH=/srv/toolchain/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mkdir -p /dev/shm /dev/pts; mount -t tmpfs shm /dev/shm; mount -t devpts pts /dev/pts
mount -t tmpfs tmp /tmp; mount -t tmpfs run /run
ip link set lo up; ip addr add 172.16.0.2/30 dev eth0; ip link set eth0 up; ip route add default via 172.16.0.1
for arg in $(cat /proc/cmdline); do case $arg in SIDE=*|SERVER=*|CLIENT=*|TRIAL=*|LOADS=*|DIAG=*) export "$arg" ;; esac; done
LOADS=${LOADS:-git,npm,untar,cargo,sqlite,meta,seq}
S=/srv/speed
# E is B with the client in /srv/new; F is a mount that does nothing.
LABEL=$SIDE BIN=/srv/br_mount
if [ "$SIDE" = E ]; then SIDE=B BIN=/srv/new/br_mount; fi
rec() { printf 'R\t%s\t%s\t%s\t%s\t%s\n' "$LABEL" "$TRIAL" "$1" "$2" "$3"; }
die() { echo "GUEST-FAIL $*"; sync; reboot -f; }
remote() { ssh -i /srv/key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "root@$SERVER" "$@"; }

mkfs.ext4 -q -F /dev/vdb || die mkfs
mkdir -p /mnt/local /mnt/s /mnt/b && mount /dev/vdb /mnt/local || die local
[ ! -e /srv/npmcache ] || cp -r /srv/npmcache /srv/cargo-home /mnt/local/ || die caches
sync

opts=vers=4.1,proto=tcp,sec=sys,hard
case $SIDE in
A) MNT=/mnt/local; W=/mnt/local/w; EXPORT= ;;
F) MNT=/mnt/b; W=/mnt/b; EXPORT= ;;
B) MNT=/mnt/b; W=/mnt/b/w; EXPORT=/data/real/e1/v000 ;;
C) MNT=/mnt/s; W=/mnt/s/w; EXPORT=/data/real/e1/v000; SPEC=$SERVER:/v000 ;;
D) MNT=/mnt/s; W=/mnt/s/w; EXPORT=/data/real/e1/v000; SPEC=$SERVER:/data/real/e1/v000 ;;
esac
case $SIDE in
B)
  mkdir -p /mnt/local/ring
  $BIN /mnt/b /mnt/local/ring "$SERVER:2049" v000 2>/tmp/client.log &
  for _ in $(seq 200); do mountpoint -q /mnt/b && break; sleep 0.1; done
  # A folder is lent once something is made in it.
  stat /mnt/b >/dev/null && mkdir $W || die "our mount: $(cat /tmp/client.log)"
  for _ in $(seq 300); do grep -q "lent: grant" /tmp/client.log && break; ls /mnt/b >/dev/null; sleep 0.2; done
  grep -q "lent: grant" /tmp/client.log || die "never lent: $(tail -20 /tmp/client.log)"
  ;;
C|D)
  mount -t nfs4 -o $opts $SPEC /mnt/s || die mount
  mkdir $W || die mkdir ;;
A) mkdir $W ;;
F) /srv/br_null /mnt/b 2>/tmp/client.log &
  for _ in $(seq 200); do mountpoint -q /mnt/b && break; sleep 0.1; done
  mountpoint -q /mnt/b || die "null mount: $(cat /tmp/client.log)" ;;
esac

# What makes what was done durable.
durable() { if [ "$SIDE" = B ]; then sync $MNT; else sync -f $MNT; fi; }
# Nothing is answered from what this guest or the server's disk cache holds.
cold() {
  durable
  if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then umount $MNT || die umount; fi
  [ -z "$EXPORT" ] || remote 'sync; echo 3 >/proc/sys/vm/drop_caches' || die server-drop
  sync; echo 3 >/proc/sys/vm/drop_caches
  if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then mount -t nfs4 -o $opts $SPEC $MNT || die remount; fi
}
# The calls the server received from this client, over one load.
wire_start() { [ -z "$EXPORT" ] || remote sh /root/cs/cap.sh start $CLIENT || die capture; }
wire_stop() { [ -z "$EXPORT" ] || echo "WIRE $SIDE $TRIAL $1 $(remote sh /root/cs/cap.sh stop)"; }
busy() { awk '/^cpu /{print ($2+$3+$4+$7+$8+$9)/100}' /proc/stat; }
srvbusy() { if [ -n "$EXPORT" ]; then remote "awk '/^cpu /{print (\$2+\$3+\$4+\$7+\$8+\$9)/100}' /proc/stat"; else echo 0; fi; }
cli() { local t=0 p; for p in $(pgrep -x br_mount); do t=$(awk -v t=$t '{print t+($14+$15)/100}' /proc/$p/stat); done; echo $t; }
ops() { awk -v m="$MNT" '$1=="device"{on=($5==m)} on && /^\t *[A-Z_0-9]+: /{n=$1; sub(":","",n); print n, $2}' /proc/self/mountstats; }
sub() { awk "BEGIN{printf \"%.3f\", $1-$2}"; }
# timed NAME CMD...: NAME the call's time, NAME.durable until it is durable.
timed() {
  local name=$1 t0 t1 t2 g0 s0 c0; shift
  durable; wire_start; ops >/tmp/ops.0; g0=$(busy); s0=$(srvbusy); c0=$(cli)
  t0=$(date +%s.%N)
  "$@" >/tmp/load.out 2>&1 || { rec "$name" FAIL -; echo "GUEST-LOADFAIL $name: $(tail -5 /tmp/load.out)"; return 1; }
  t1=$(date +%s.%N)
  durable || { rec "$name" FAIL-sync -; return 1; }
  t2=$(date +%s.%N)
  rec "$name" "$(sub $t1 $t0)" s
  rec "$name.durable" "$(sub $t2 $t0)" s
  rec "$name.guestcpu" "$(sub $(busy) $g0)" cpu-s
  [ -z "$EXPORT" ] || rec "$name.servercpu" "$(sub $(srvbusy) $s0)" cpu-s
  [ "$SIDE" != B ] || rec "$name.clientcpu" "$(sub $(cli) $c0)" cpu-s
  if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then
    ops | awk 'NR==FNR{a[$1]=$2;next} $2-a[$1]>0{printf "%s=%d ",$1,$2-a[$1]}' /tmp/ops.0 - >/tmp/ops.d
    echo "OPS $SIDE $TRIAL $name $(cat /tmp/ops.d)"
  fi
  wire_stop $name
}
# The server's tree below the load's folder is what this guest sees.
same() {
  [ -n "$EXPORT" ] || return 0
  durable || die "sync before comparing $1"
  python3 -I $S/manifest.py $W/$1 >/tmp/guest.manifest || die "guest manifest $1"
  remote python3 -I /root/manifest.py $EXPORT/w/$1 >/tmp/server.manifest || die "server manifest $1"
  if cmp -s /tmp/guest.manifest /tmp/server.manifest; then
    echo "SAME $LABEL $TRIAL $1 $(wc -l </tmp/guest.manifest) entries"
  else
    echo "DIFFER $LABEL $TRIAL $1"; diff /tmp/guest.manifest /tmp/server.manifest | head -20
    die "trees differ after $1"
  fi
}
has() { case ,$LOADS, in *,$1,*) return 0 ;; esac; return 1; }

if has lat; then
  # A lent folder has room for 1024 opens: create stays under it, create-many
  # does not. Creates last: they leave large folders.
  for one in chmod:10000 utimes:10000 write:10000 create:900 create-many:10000; do
    name=${one%:*} count=${one#*:}
    d=$W/lat-$name
    [ $SIDE = F ] && d=$W/$name
    mkdir $d 2>/dev/null || [ $SIDE = F ] || die "mkdir lat"
    [ $SIDE = F ] && d=$W
    [ $SIDE = F ] || { durable; wire_start; }
    v=$(python3 -I $S/lat.py $d ${name%-many} $count 2>/tmp/load.out) || die "lat $name: $(tail -3 /tmp/load.out)"
    rec lat-$name "${v#* }" us
    [ $SIDE = F ] || { durable || die "sync after lat $name"; wire_stop lat-$name; same lat-$name; }
  done
fi
if [ $SIDE = F ]; then echo GUEST-DONE; sync; reboot -f; fi

rec ping "$(ping -c 20 -i 0.05 -q $SERVER | awk -F/ '/^rtt/{print $5}')" ms
if has git || has npm; then
  timed git-clone git clone -q --no-local /srv/express.git $W/express
  git -C $W/express checkout -q v5.1.0 || die checkout
  timed git-status-warm git -C $W/express status --porcelain
  cold
  timed git-status-cold git -C $W/express status --porcelain
  same express
fi
if has npm; then
  cp /srv/lock.json $W/express/package-lock.json
  timed npm-ci sh -c "cd $W/express && npm ci --offline --no-audit --no-fund --cache /mnt/local/npmcache"
  same express
  # The whole tree with its owners, to hold one side against another.
  python3 -I $S/manifest.py --owners $W/express >/tmp/tree.manifest || die "manifest with owners"
  remote "mkdir -p /root/br && cat >/root/br/npmtree-$TRIAL-$LABEL.txt" </tmp/tree.manifest || die "keep the tree"
fi
if has untar; then
  mkdir $W/untar
  timed untar tar -C $W/untar -xf /srv/tree.tar
  same untar
  # The program's own writes, which decide how many reach a mount without the
  # write-back cache.
  if [ $SIDE = A ]; then
    mkdir $W/untar-traced && strace -f -qq -e signal=none -e trace=write -o /tmp/writes tar -C $W/untar-traced -xf /srv/tree.tar || die strace
    rec untar-write-calls "$(grep -c ' write(' /tmp/writes)" calls
    rec untar-files "$(find $W/untar-traced -type f | wc -l)" files
  fi
fi
if has cargo; then
  git clone -q /srv/rg.git -b 14.1.1 $W/rg || die rg
  timed cargo-build sh -c "cd $W/rg && CARGO_HOME=/mnt/local/cargo-home CARGO_TARGET_DIR=$W/rg/target cargo build -q --offline -j 4"
  same rg
fi
if has sqlite; then
  for n in 1 16; do
    mkdir $W/sq$n; python3 -I $S/sqlite_load.py init $W/sq$n/db wal || die sqlite-init
    durable; wire_start; ops >/tmp/ops.0; g0=$(busy); s0=$(srvbusy); c0=$(cli)
    if v=$(python3 -I $S/sqlite_load.py bench $W/sq$n/db 30 $n 2>/tmp/load.out); then
      commits=$(echo "$v" | sed -n 's/.*commits=\([0-9]*\).*/\1/p')
      rec sqlite-full-$n "$(echo "$v" | sed -n 's/.*per_second=//p')" commits/s
      rec sqlite-full-$n.guestcpu "$(sub $(busy) $g0)" cpu-s
      [ -z "$EXPORT" ] || rec sqlite-full-$n.servercpu "$(sub $(srvbusy) $s0)" cpu-s
      [ "$SIDE" != B ] || rec sqlite-full-$n.clientcpu "$(sub $(cli) $c0)" cpu-s
      if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then echo "OPS $SIDE $TRIAL sqlite-$n commits=$commits $(ops | awk 'NR==FNR{a[$1]=$2;next} $2-a[$1]>0{printf "%s=%d ",$1,$2-a[$1]}' /tmp/ops.0 -)"; fi
    else rec sqlite-full-$n FAIL -; echo "GUEST-LOADFAIL sqlite $(tail -5 /tmp/load.out)"; fi
    durable; wire_stop sqlite-full-$n
    same sq$n
  done
fi
if has meta; then
  for p in 1 16; do
    mkdir $W/meta$p; durable; cold; wire_start; g0=$(busy); s0=$(srvbusy); c0=$(cli); ops >/tmp/ops.0
    t0=$(date +%s.%N)
    if python3 -I $S/meta.py $W/meta$p $p 4000 >/tmp/meta.v 2>/tmp/load.out; then
      t1=$(date +%s.%N)
      while read op v; do rec meta$p-$op $v ops/s; done </tmp/meta.v
      durable; t2=$(date +%s.%N)
      rec meta$p.total.durable "$(sub $t2 $t0)" s
      rec meta$p.guestcpu "$(sub $(busy) $g0)" cpu-s
      [ -z "$EXPORT" ] || rec meta$p.servercpu "$(sub $(srvbusy) $s0)" cpu-s
      [ "$SIDE" != B ] || rec meta$p.clientcpu "$(sub $(cli) $c0)" cpu-s
      if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then echo "OPS $SIDE $TRIAL meta$p $(ops | awk 'NR==FNR{a[$1]=$2;next} $2-a[$1]>0{printf "%s=%d ",$1,$2-a[$1]}' /tmp/ops.0 -)"; fi
    else rec meta$p FAIL -; echo "GUEST-LOADFAIL meta $(tail -5 /tmp/load.out)"; fi
    durable; wire_stop meta$p
    same meta$p
  done
fi
if has seq; then
  mkdir $W/seq
  timed seq-write dd if=/dev/zero of=$W/seq/big bs=1M count=1024 conv=fsync
  cold
  timed seq-read dd if=$W/seq/big of=/dev/null bs=1M
  cold
  if v=$(python3 -I $S/during.py $MNT dd if=$W/seq/big of=/dev/null bs=1M 2>/tmp/load.out); then
    read -r calls p50 p99 max <<<"$v"
    rec small-during-read.calls "$calls" calls
    rec small-during-read.p50 "$p50" ms
    rec small-during-read.p99 "$p99" ms
    rec small-during-read.max "$max" ms
  else rec small-during-read FAIL -; echo "GUEST-LOADFAIL during $(tail -3 /tmp/load.out)"; fi
  same seq
fi
if [ "$SIDE" = B ]; then
  grep -c . /tmp/client.log | sed 's/^/CLIENTLOG-LINES /'
  grep -v "lent: grant" /tmp/client.log | head -200 | sed 's/^/CLIENTLOG /'
  echo "CLIENTLOG-COUNT lost=$(grep -ci 'lost' /tmp/client.log) eio=$(grep -ciE 'EIO|input/output' /tmp/client.log) never-lent=$(grep -c 'never lent' /tmp/client.log)"
fi
[ "$SIDE" = A ] || { umount $MNT || echo "GUEST-FAIL umount"; }
echo GUEST-DONE
sync
reboot -f
