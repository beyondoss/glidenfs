#!/bin/bash
# x.sh A|B LIST OUT: xfstests, one test a run of check, so that each has its
# verdict, its counters and a time limit. A: our client hooked in as
# FSTYP=fuse with mount.fuse.glidenfs; B: FSTYP=nfs. A finished test is not run
# again.
SIDE=$1 list=$2 out=$3; . /opt/eh/common.sh
export LC_ALL=C
mkdir -p $out/bad /mnt/test /mnt/scratch
cd /root/xfstests-dev
if [ $SIDE = A ]; then
    flag=-fuse
    cat >local.config <<CFG
export FSTYP=fuse
export FUSE_SUBTYP=.glidenfs
export TEST_DEV=gnfstest
export TEST_DIR=/mnt/test
export SCRATCH_DEV=gnfsscr
export SCRATCH_MNT=/mnt/scratch
CFG
else
    flag=-nfs
    o=vers=4.1,proto=tcp,sec=sys,hard
    cat >local.config <<CFG
export FSTYP=nfs
export TEST_DEV=$SERVER:/v000
export TEST_DIR=/mnt/test
export SCRATCH_DEV=$SERVER2:/v000
export SCRATCH_MNT=/mnt/scratch
export NFS_MOUNT_OPTIONS="-o $o"
export TEST_FS_MOUNT_OPTS="-o $o"
CFG
fi
[ -e $out/server-up ] || { server_start || { echo "server start failed"; exit 1; }; touch $out/server-up; }
[ -e $out/tests.tsv ] || printf 'test\tverdict\tseconds\tapplied_test\tapplied_scr\tgrants\tgivebacks\trequests\tlost_lines\n' >$out/tests.tsv
for t in $(cat $list); do
    cut -f1 $out/tests.tsv | command grep -qx $t && continue
    before=$(counts); t0=$(date +%s); echo "$(up) EH-TEST $t" >>$out/marks
    timeout -k 60 ${PER_TEST:-900} ./check $flag $t >$out/last.log 2>&1
    rc=$?
    if [ $rc = 124 ] || [ $rc = 137 ]; then v=timeout
    elif command grep -q "^Not run: $t" $out/last.log; then v=notrun
    elif command grep -q "^Passed all 1 tests" $out/last.log; then v=pass
    elif command grep -q "^Failures: $t" $out/last.log; then v=fail
    else v=error-$rc; fi
    echo "$t $v $(($(date +%s) - t0)) $(delta "$before" "$(counts)")" | tr ' ' '\t' >>$out/tests.tsv
    case $v in
    notrun) echo "$t $(cat results/$t.notrun 2>/dev/null | head -1)" >>$out/notrun.txt ;;
    pass) ;;
    *)
        d=$out/bad/${t/\//-}; mkdir -p $d
        cp $out/last.log $d/check.log
        cp results/$t.out.bad results/$t.full results/$t.dmesg $d/ 2>/dev/null
        diff -u tests/$t.out results/$t.out.bad >$d/diff 2>/dev/null
        tail -c 20000 /var/tmp/eh/client-test.log >$d/client-test.log 2>/dev/null
        tail -c 20000 /var/tmp/eh/client-scr.log >$d/client-scr.log 2>/dev/null
        remote 'tail -c 20000 /var/tmp/glide.err' >$d/server.log 2>/dev/null
        ;;
    esac
    case $v in timeout | error*)
        # A hung test: end its programs and both mounts, and go on.
        pkill -9 -f "/root/xfstests-dev/ltp/" 2>/dev/null
        fuser -km /mnt/test /mnt/scratch >/dev/null 2>&1
        down /mnt/scratch scr; down /mnt/test test
        ;;
    esac
    rm -rf results/*
done
echo XFSTESTS-DONE $SIDE $out
