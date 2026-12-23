#!/usr/bin/env bash
# SQLite with rollback journals (DELETE mode) from two clients. MOUNT_OPTS is
# given to both mounts (run.sh). hot-journal is verify/README.md's case: A dies
# with uncommitted pages on the server while B has seen there is no journal.
# two-clients is the load of sqlite_load.py on both, writers killed and the
# server restarted.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
seconds=${SECONDS_LOAD:-180}
load="python3 -I $here/sqlite_load.py"
other "umount -l $MNT 2>/dev/null; mkdir -p $MNT && mount -t nfs4 -o $OPTS $SPEC $MNT" || { fail second-mount "cannot mount"; exit 1; }
trap 'other umount -l $MNT 2>/dev/null' EXIT

hot() {
    local db=$MNT/hot/db a before busy after whole
    mkdir $MNT/hot && $load init $db delete || return 1
    python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.executemany("INSERT INTO t VALUES (0,?,0,0,randomblob(3000))", [(i,) for i in range(100)]); c.commit()' $db || return 1
    # B is one connection that stays open, as an application's does. It has read
    # one row, so most pages are still to be read from the server.
    coproc B { other "$load shell $db"; }
    ask() { echo "$1" >&"${B[1]}" && read -r -t 30 answer <&"${B[0]}" && echo "$answer"; }
    seen="SELECT count(*), sum(doomed) FROM t"
    before=$(ask "SELECT doomed FROM t WHERE rowid=1")
    rm -f /var/tmp/hot.inside
    python3 -I - $db <<'PY' &
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("PRAGMA cache_size=5")
c.execute("BEGIN IMMEDIATE")
c.execute("UPDATE t SET doomed=1")
open("/var/tmp/hot.inside", "w").close()
time.sleep(600)
PY
    a=$!
    while [ ! -e /var/tmp/hot.inside ]; do sleep 0.1; kill -0 $a || return 1; done
    rm /var/tmp/hot.inside
    sync -d $db
    busy=$(ask "BEGIN IMMEDIATE")
    kill -9 $a
    wait $a 2>/dev/null
    after=$(ask "$seen")
    whole=$(ask "PRAGMA integrity_check")
    eval "exec ${B[1]}>&-"
    echo "B before: $before; while A wrote: $busy; after A died: $after $whole"
    [[ $before == "[(0,)]" && $busy == *locked* && $after == "[(100, 0)]" && $whole == "[('ok',)]" ]]
}
check hot-journal hot

db=$MNT/two/db run=/var/tmp/two-run
two() {
    mkdir $MNT/two && $load init $db delete || return 1
    rm -rf $run && other rm -rf $run || return 1
    other "$load run $db $run $seconds 100 4 2" >"$OUT/other.run" 2>&1 &
    local b=$!
    $load run $db $run $seconds 0 4 2 $RESTART
    local rc=$?
    wait $b || rc=1
    cat "$OUT/other.run"
    return $rc
}
check two-clients-load two
rm -rf $run-b && mkdir $run-b && other "tar -C $run -cf - ." | tar -C $run-b -xf -
check remount remount || exit 1
check two-clients-every-commit $load check $db $run $run-b
cat "$OUT/hot-journal.log" "$OUT/two-clients-load.log" "$OUT/two-clients-every-commit.log"
