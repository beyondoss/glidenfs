#!/usr/bin/env bash
# SQLite in WAL mode: 16 processes on this one client, writers killed -9 inside
# transactions and the NFS server restarted half way. Then, from a fresh mount:
# every acknowledged commit, no uncommitted row, integrity_check. Commits per
# second here and on the client's own disk.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
seconds=${SECONDS_LOAD:-240}
load="python3 -I $here/sqlite_load.py"
db=$MNT/wal/db run=/var/tmp/wal-run
rm -rf $run && mkdir $MNT/wal
check init $load init $db wal || exit 1
check writers-readers-kills-restart $load run $db $run $seconds 0 12 4 $RESTART
cat "$OUT/writers-readers-kills-restart.log"
check remount remount || exit 1
check every-commit-none-uncommitted $load check $db $run
cat "$OUT/every-commit-none-uncommitted.log"
bench() { # name dir
    local n
    for n in 1 16; do
        rm -rf "$2" && mkdir -p "$2" && $load init "$2/db" wal && echo "$1 $($load bench "$2/db" 30 $n)" | tee -a "$OUT/speed"
    done
}
bench mount $MNT/bench
bench local-disk /var/tmp/bench
