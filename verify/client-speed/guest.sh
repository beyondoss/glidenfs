#!/bin/bash
# PID 1 of the measuring guest. The kernel command line gives SIDE (A local
# ext4, B our client, C stock client on our server, D stock client on nfsd,
# E AWS EFS at EFS_IP; M<MiB> is B built with m3.py's counters in a guest of
# that size, S is B under strace -c), SERVER (address), TRIAL and LOADS. Results go to the console as lines
# "R<tab>side<tab>trial<tab>name<tab>value<tab>unit".
export PATH=/srv/toolchain/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mkdir -p /dev/shm /dev/pts; mount -t tmpfs shm /dev/shm; mount -t devpts pts /dev/pts
mount -t tmpfs tmp /tmp; mount -t tmpfs run /run
ip link set lo up; ip addr add 172.16.0.2/30 dev eth0; ip link set eth0 up; ip route add default via 172.16.0.1
for arg in $(cat /proc/cmdline); do case $arg in SIDE=*|SERVER=*|CLIENT=*|TRIAL=*|LOADS=*|EFS_IP=*) export "$arg" ;; esac; done
LOADS=${LOADS:-git,npm,untar,cargo,sqlite,meta,seq,lost,hand}
S=/srv/speed
# F is a mount that does nothing.
LABEL=$SIDE BIN=/srv/br_mount STRACE=
case $SIDE in
M*) SIDE=B BIN=/srv/m3/br_mount ;;
S) SIDE=B STRACE=1 ;;
# Another build of the client, put at /srv/x for one comparison.
X) SIDE=B BIN=/srv/x/br_mount ;;
esac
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
E) MNT=/mnt/s; W=/mnt/s/w; EXPORT=/mnt/efs/v000; SPEC=$EFS_IP:/v000
  # AWS's own mount options for a client without their helper.
  opts=nfsvers=4.1,rsize=1048576,wsize=1048576,hard,timeo=600,retrans=2,noresvport ;;
esac
# The calls are captured where the server is ours to capture on.
CAP=$EXPORT; [ "$SIDE" != E ] || CAP=
kernel() { case $SIDE in C|D|E) return 0 ;; esac; return 1; }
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
C|D|E)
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
  if kernel; then umount $MNT || die umount; fi
  [ -z "$EXPORT" ] || remote 'sync; echo 3 >/proc/sys/vm/drop_caches' || die server-drop
  sync; echo 3 >/proc/sys/vm/drop_caches
  if kernel; then mount -t nfs4 -o $opts $SPEC $MNT || die remount; fi
}
# The calls the server received from this client, over one load.
wire_start() { [ -z "$CAP" ] || remote sh /root/cs/cap.sh start $CLIENT || die capture; }
wire_stop() { [ -z "$CAP" ] || echo "WIRE $SIDE $TRIAL $1 $(remote sh /root/cs/cap.sh stop)"; }
busy() { awk '/^cpu /{print ($2+$3+$4+$7+$8+$9)/100}' /proc/stat; }
srvbusy() { if [ -n "$CAP" ]; then remote "awk '/^cpu /{print (\$2+\$3+\$4+\$7+\$8+\$9)/100}' /proc/stat"; else echo 0; fi; }
cli() { local t=0 p; for p in $(pgrep -x br_mount); do t=$(awk -v t=$t '{print t+($14+$15)/100}' /proc/$p/stat); done; echo $t; }
ops() { awk -v m="$MNT" '$1=="device"{on=($5==m)} on && /^\t *[A-Z_0-9]+: /{n=$1; sub(":","",n); print n, $2}' /proc/self/mountstats; }
sub() { awk "BEGIN{printf \"%.3f\", $1-$2}"; }
# Side S: the client's system calls over one load.
st_start() {
  [ -n "$STRACE" ] || return 0
  strace -f -c -S calls -o /tmp/strace $(pgrep -x br_mount | sed 's/^/-p /') 2>/dev/null & STPID=$!
  sleep 1
}
st_stop() {
  [ -n "$STRACE" ] || return 0
  kill -INT $STPID; wait $STPID 2>/dev/null
  head -25 /tmp/strace | sed "s/^/STRACE $1 /"
}
# Side M: lent folders listed again over one load, from m3.py's log lines.
m3_start() { M3AT=$(cat /tmp/client.log 2>/dev/null | wc -l); }
m3_stop() {
  case $LABEL in M*) ;; *) return 0 ;; esac
  tail -n +$((M3AT + 1)) /tmp/client.log | awk '
    /M3 dropped/ {dropped++}
    /M3 listed/ {a=n=u=0; k=split($0, f, /[ =]+/); for (i=1;i<k;i++) {if (f[i]=="again") a=f[i+1]; if (f[i]=="names") n=f[i+1]; if (f[i]=="us") u=f[i+1]}
      if (a+0) {again++; names+=n; us+=u} else {first++; fu+=u}}
    END {printf "dropped %d calls\nrelisted %d times\nrelisted-names %d names\nrelisted-ms %.1f ms\nlisted-first %d times\nlisted-first-ms %.1f ms\n", dropped, again, names, us/1000, first, fu/1000}' >/tmp/m3.v
  while read -r what value unit; do rec "$1.m3-$what" "$value" "$unit"; done </tmp/m3.v
}
# timed NAME CMD...: NAME the call's time, NAME.durable until it is durable.
timed() {
  local name=$1 t0 t1 t2 g0 s0 c0; shift
  durable; m3_start; st_start; wire_start; ops >/tmp/ops.0; g0=$(busy); s0=$(srvbusy); c0=$(cli)
  t0=$(date +%s.%N)
  "$@" >/tmp/load.out 2>&1 || { rec "$name" FAIL -; echo "GUEST-LOADFAIL $name: $(tail -5 /tmp/load.out)"; return 1; }
  t1=$(date +%s.%N)
  durable || { rec "$name" FAIL-sync -; return 1; }
  t2=$(date +%s.%N)
  rec "$name" "$(sub $t1 $t0)" s
  rec "$name.durable" "$(sub $t2 $t0)" s
  rec "$name.guestcpu" "$(sub $(busy) $g0)" cpu-s
  [ -z "$CAP" ] || rec "$name.servercpu" "$(sub $(srvbusy) $s0)" cpu-s
  [ "$SIDE" != B ] || rec "$name.clientcpu" "$(sub $(cli) $c0)" cpu-s
  if kernel; then
    ops | awk 'NR==FNR{a[$1]=$2;next} $2-a[$1]>0{printf "%s=%d ",$1,$2-a[$1]}' /tmp/ops.0 - >/tmp/ops.d
    echo "OPS $SIDE $TRIAL $name $(cat /tmp/ops.d)"
  fi
  wire_stop $name; st_stop $name; m3_stop $name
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
    durable; st_start; wire_start; ops >/tmp/ops.0; g0=$(busy); s0=$(srvbusy); c0=$(cli)
    if v=$(python3 -I $S/sqlite_load.py bench $W/sq$n/db 30 $n 2>/tmp/load.out); then
      commits=$(echo "$v" | sed -n 's/.*commits=\([0-9]*\).*/\1/p')
      rec sqlite-full-$n "$(echo "$v" | sed -n 's/.*per_second=//p')" commits/s
      rec sqlite-full-$n.guestcpu "$(sub $(busy) $g0)" cpu-s
      [ -z "$CAP" ] || rec sqlite-full-$n.servercpu "$(sub $(srvbusy) $s0)" cpu-s
      [ "$SIDE" != B ] || rec sqlite-full-$n.clientcpu "$(sub $(cli) $c0)" cpu-s
      if kernel; then echo "OPS $SIDE $TRIAL sqlite-$n commits=$commits $(ops | awk 'NR==FNR{a[$1]=$2;next} $2-a[$1]>0{printf "%s=%d ",$1,$2-a[$1]}' /tmp/ops.0 -)"; fi
    else rec sqlite-full-$n FAIL -; echo "GUEST-LOADFAIL sqlite $(tail -5 /tmp/load.out)"; fi
    durable; wire_stop sqlite-full-$n; st_stop sqlite-full-$n
    same sq$n
  done
fi
if has meta; then
  for p in 1 16; do
    mkdir $W/meta$p; durable; cold; st_start; wire_start; g0=$(busy); s0=$(srvbusy); c0=$(cli); ops >/tmp/ops.0
    t0=$(date +%s.%N)
    if python3 -I $S/meta.py $W/meta$p $p 4000 >/tmp/meta.v 2>/tmp/load.out; then
      t1=$(date +%s.%N)
      while read op v; do rec meta$p-$op $v ops/s; done </tmp/meta.v
      durable; t2=$(date +%s.%N)
      rec meta$p.total.durable "$(sub $t2 $t0)" s
      rec meta$p.guestcpu "$(sub $(busy) $g0)" cpu-s
      [ -z "$CAP" ] || rec meta$p.servercpu "$(sub $(srvbusy) $s0)" cpu-s
      [ "$SIDE" != B ] || rec meta$p.clientcpu "$(sub $(cli) $c0)" cpu-s
      if kernel; then echo "OPS $SIDE $TRIAL meta$p $(ops | awk 'NR==FNR{a[$1]=$2;next} $2-a[$1]>0{printf "%s=%d ",$1,$2-a[$1]}' /tmp/ops.0 -)"; fi
    else rec meta$p FAIL -; echo "GUEST-LOADFAIL meta $(tail -5 /tmp/load.out)"; fi
    durable; wire_stop meta$p; st_stop meta$p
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
if has lost; then
  # Audit H2: many names in a lent folder, the cache dropped, every one looked up.
  lent() { echo "grants=$(grep -c 'lent: grant' /tmp/client.log) givebacks=$(grep -c giveback_total /tmp/client.log)"; }
  mkdir $W/lost
  wire_start; python3 -I $S/lost.py $W/lost/d0 4000 make || die "lost make"; wire_stop lost-make
  for step in stat again ls; do
    [ "$SIDE" != B ] || echo "GUEST-LOST $TRIAL before-$step $(lent)"
    wire_start
    said=$(python3 -I $S/lost.py $W/lost/d0 4000 $step | tr '\n' ' ')
    echo "GUEST-LOST $TRIAL $said"
    [ $step != stat ] || rec lost-enoent "$(echo "$said" | sed -n 's/^stat enoent=\([0-9]*\).*/\1/p')" names
    [ "$SIDE" != B ] || echo "GUEST-LOST $TRIAL after-$step $(lent)"
    wire_stop lost-$step
  done
  same lost
fi
if has hand; then
  case $SIDE in
  A) OTHER=$W ;;
  B) mkdir -p /mnt/b2 /mnt/local/ring2
    $BIN /mnt/b2 /mnt/local/ring2 "$SERVER:2049" v000 2>/tmp/client2.log &
    for _ in $(seq 200); do mountpoint -q /mnt/b2 && break; sleep 0.1; done
    mountpoint -q /mnt/b2 || die "second mount: $(cat /tmp/client2.log)"
    OTHER=/mnt/b2/w ;;
  # The kernel is one client to the server: a second mount, with its own cache.
  *) mkdir -p /mnt/s2 && mount -t nfs4 -o $opts,nosharecache $SPEC /mnt/s2 || die "second mount"
    OTHER=/mnt/s2/w ;;
  esac
  mkdir $W/hand
  durable; wire_start
  if python3 -I $S/hand.py $W/hand $OTHER/hand 20 >/tmp/hand.v 2>/tmp/load.out; then
    while read -r what value; do
      rec hand-$what $value ms
    done </tmp/hand.v
  else
    grep -q DIFFER /tmp/load.out && { echo "DIFFER $LABEL $TRIAL hand $(tail -1 /tmp/load.out)"; die "hand"; }
    rec hand-read FAIL -; echo "GUEST-LOADFAIL hand $(tail -3 /tmp/load.out)"
  fi
  wire_stop hand
  # What the second mount did is made durable, and the first looks afresh.
  case $SIDE in B) sync /mnt/b2 ;; C|D|E) sync -f /mnt/s2 ;; esac
  cold
  same hand
  case $SIDE in B) umount /mnt/b2 ;; C|D|E) umount /mnt/s2 ;; esac
fi
if [ "$SIDE" = B ]; then
  echo "CLIENTLOG-GRANTS $(grep -c 'lent: grant' /tmp/client.log)"
  grep -c . /tmp/client.log | sed 's/^/CLIENTLOG-LINES /'
  grep -vE "lent: grant|M3 " /tmp/client.log | head -200 | sed 's/^/CLIENTLOG /'
  echo "CLIENTLOG-COUNT lost=$(grep -ci 'lost' /tmp/client.log) eio=$(grep -ciE 'EIO|input/output' /tmp/client.log) never-lent=$(grep -c 'never lent' /tmp/client.log)"
fi
[ "$SIDE" = A ] || { umount $MNT || echo "GUEST-FAIL umount"; }
echo GUEST-DONE
sync
reboot -f
