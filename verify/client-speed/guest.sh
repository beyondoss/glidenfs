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
rec() { printf 'R\t%s\t%s\t%s\t%s\t%s\n' "$SIDE" "$TRIAL" "$1" "$2" "$3"; }
clientlog() { [ ! -s /tmp/client.log ] || grep -av ': lent: grant' /tmp/client.log | tail -60 | sed 's/^/CLIENTLOG /'; echo "CLIENTLOG grants=$(grep -ac 'lent: grant' /tmp/client.log 2>/dev/null)"; }
die() { echo "GUEST-FAIL $*"; clientlog; dmesg | grep -ai fuse | tail -5; reboot -f; }
remote() { ssh -i /srv/key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "root@$SERVER" "$@"; }

mkfs.ext4 -q -F /dev/vdb || die mkfs
mkdir -p /mnt/local /mnt/s /mnt/b && mount /dev/vdb /mnt/local || die local
cp -r /srv/npmcache /srv/cargo-home /mnt/local/ || die caches
sync

opts=vers=4.1,proto=tcp,sec=sys,hard
case $SIDE in
A) MNT=/mnt/local; W=/mnt/local/w; EXPORT= ;;
B) MNT=/mnt/b; W=/mnt/b/w; EXPORT=/data/real/e1/v000 ;;
C) MNT=/mnt/s; W=/mnt/s/w; EXPORT=/data/real/e1/v000; SPEC=$SERVER:/v000 ;;
D) MNT=/mnt/s; W=/mnt/s/w; EXPORT=/data/real/e1/v000; SPEC=$SERVER:/data/real/e1/v000 ;;
esac
case $SIDE in
B)
  mkdir -p /mnt/local/ring
  /srv/br_mount /mnt/b /mnt/local/ring "$SERVER:2049" v000 2>/tmp/client.log &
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
esac

# What makes what was done durable.
durable() { if [ "$SIDE" = B ]; then sync $MNT; else sync -f $MNT; fi; }
# Nothing is answered from what this guest or the server's disk cache holds.
cold() {
  beat cold
  durable
  if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then umount $MNT || die umount; fi
  [ -z "$EXPORT" ] || remote 'sync; echo 3 >/proc/sys/vm/drop_caches' || die server-drop
  sync; echo 3 >/proc/sys/vm/drop_caches
  if [ "$SIDE" = C ] || [ "$SIDE" = D ]; then mount -t nfs4 -o $opts $SPEC $MNT || die remount; fi
}
# The calls the server received from this client, over one load.
wire_start() { [ -z "$EXPORT" ] || remote sh /root/cs/cap.sh start $CLIENT || die capture; }
wire_stop() { [ -z "$EXPORT" ] || echo "WIRE $SIDE $TRIAL $1 $(remote sh /root/cs/cap.sh stop $1)"; }
busy() { awk '/^cpu /{print ($2+$3+$4+$7+$8+$9)/100}' /proc/stat; }
srvbusy() { if [ -n "$EXPORT" ]; then remote "awk '/^cpu /{print (\$2+\$3+\$4+\$7+\$8+\$9)/100}' /proc/stat"; else echo 0; fi; }
cli() { local t=0 p; for p in $(pgrep -x br_mount); do t=$(awk -v t=$t '{print t+($14+$15)/100}' /proc/$p/stat); done; echo $t; }
ops() { awk -v m="$MNT" '$1=="device"{on=($5==m)} on && /^\t *[A-Z_0-9]+: /{n=$1; sub(":","",n); print n, $2}' /proc/self/mountstats; }
sub() { awk "BEGIN{printf \"%.3f\", $1-$2}"; }
# timed NAME CMD...: NAME the call's time, NAME.durable until it is durable.
timed() {
  local name=$1 t0 t1 t2 g0 s0 c0; shift; beat $name
  durable; wire_start; ops >/tmp/ops.0; g0=$(busy); s0=$(srvbusy); c0=$(cli)
  t0=$(date +%s.%N)
  "$@" >/tmp/load.out 2>&1 || { rec "$name" FAIL -; echo "GUEST-LOADFAIL $name: $(tail -5 /tmp/load.out)"; clientlog; wire_stop $name; return 1; }
  t1=$(date +%s.%N)
  durable 2>/tmp/sync.err || { rec "$name" FAIL-sync -; echo "GUEST-LOADFAIL $name sync: $(cat /tmp/sync.err)"; clientlog; return 1; }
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
  beat same-$1
  durable || die "sync before comparing $1"
  python3 -I $S/manifest.py $W/$1 >/tmp/guest.manifest || die "guest manifest $1"
  remote python3 -I /root/manifest.py $EXPORT/w/$1 >/tmp/server.manifest || die "server manifest $1"
  if cmp -s /tmp/guest.manifest /tmp/server.manifest; then
    echo "SAME $SIDE $TRIAL $1 $(wc -l </tmp/guest.manifest) entries"
  else
    echo "DIFFER $SIDE $TRIAL $1"; diff /tmp/guest.manifest /tmp/server.manifest | head -20
    die "trees differ after $1"
  fi
}
# A step that stops moving: say what every stuck process waits on, then off.
beat() { echo "$1" >/tmp/beat; }
(
  last= n=0
  while sleep 5; do
    now=$(stat -c %Y /tmp/beat 2>/dev/null)
    if [ "$now" = "$last" ]; then n=$((n + 5)); else n=0 last=$now; fi
    [ $n -lt 300 ] && continue
    echo "GUEST-HANG $(cat /tmp/beat)"
    sed 's/^/HANG-CLIENTLOG /' /tmp/client.log | tail -60
    for p in /proc/[0-9]*; do
      for t in $p/task/*; do
        st=$(awk '{print $3}' $t/stat 2>/dev/null)
        cmd=$(tr '\0' ' ' <$p/cmdline 2>/dev/null | cut -c1-120)
        case "$st:$cmd" in D:*|*:*br_mount*|*:*npm*) echo "HANG ${t#/proc/} $st $(cat $t/wchan 2>/dev/null) syscall=$(cut -d' ' -f1-4 $t/syscall 2>/dev/null) $cmd"; [ "$st" = D ] && sed 's/^/HANG-STACK /' $t/stack ;; esac
      done
    done
    ls -l /proc/$(pgrep -n -x npm 2>/dev/null || pgrep -n -f 'npm ci')/fd 2>/dev/null | sed 's/^/HANG-FD /' | head -30
    reboot -f
  done
) &
# What the client does during one load: DIAG=perf samples every CPU, DIAG=strace
# counts the client's system calls (and slows it: its times do not count).
diag_start() {
  [ "$SIDE" = B ] || return 0
  case ${DIAG:-} in
  perf)
    remote 'nohup perf record -q -a -e cpu-clock -F 999 --call-graph=dwarf,16384 -o /dev/shm/perf.data >/root/perf.log 2>&1 & echo $! >/root/perf.pid'
    perf record -q -a -e cpu-clock -F 999 --call-graph=dwarf,16384 -o /mnt/local/perf.data >/tmp/perf.log 2>&1 &
    diag=$!; sleep 1 ;;
  strace)
    args=; for p in $(pgrep -x br_mount); do args="$args -p $p"; done
    strace -f -qq -yy -xx -s 8 -o /mnt/local/strace.txt $args &
    diag=$!; sleep 1 ;;
  esac
}
diag_stop() {
  [ "$SIDE" = B ] || return 0
  [ -n "${DIAG:-}" ] || return 0
  beat diag; kill -INT $diag; wait $diag
  if [ "$DIAG" = strace ]; then
    python3 -I $S/diag.py /mnt/local/strace.txt | sed 's/^/DIAG /'
    return
  fi
  remote 'kill -INT $(cat /root/perf.pid); while kill -0 $(cat /root/perf.pid) 2>/dev/null; do sleep 0.2; done; perf script -i /dev/shm/perf.data -F comm,tid,ip,sym,dso >/root/server.perf.txt 2>/dev/null; rm /dev/shm/perf.data'
  perf script -i /mnt/local/perf.data -F comm,tid,ip,sym,dso >/mnt/local/perf.txt 2>/dev/null &
  s=$!; while kill -0 $s 2>/dev/null; do beat diag-$(date +%s); sleep 5; done
  rm /mnt/local/perf.data; sync
}
has() { case ,$LOADS, in *,$1,*) return 0 ;; esac; return 1; }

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
fi
if has untar; then
  mkdir $W/untar
  diag_start
  timed untar tar -C $W/untar -xf /srv/tree.tar
  diag_stop
  same untar
fi
if has cargo; then
  git clone -q /srv/rg.git -b 14.1.1 $W/rg || die rg
  timed cargo-build sh -c "cd $W/rg && CARGO_HOME=/mnt/local/cargo-home CARGO_TARGET_DIR=$W/rg/target cargo build -q --offline -j 4"
  same rg
fi
if has sqlite; then
  for n in 1 16; do
    beat sqlite$n; mkdir $W/sq$n; python3 -I $S/sqlite_load.py init $W/sq$n/db wal || die sqlite-init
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
    beat meta$p; mkdir $W/meta$p; durable; cold; wire_start; g0=$(busy); s0=$(srvbusy); c0=$(cli); ops >/tmp/ops.0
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
  same seq
fi
if [ "$SIDE" = B ]; then
  grep -c . /tmp/client.log | sed 's/^/CLIENTLOG-LINES /'
  grep -v "lent: grant" /tmp/client.log | head -40 | sed 's/^/CLIENTLOG /'
fi
[ "$SIDE" = A ] || { umount $MNT || echo "GUEST-FAIL umount"; }
echo GUEST-DONE
sync
reboot -f
