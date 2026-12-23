#!/usr/bin/env bash
# The official Postgres image with its data directory on the mount: init,
# pgbench load, restart Postgres, restart the NFS server mid-load, kill
# Postgres; then every acknowledged transaction and pg_amcheck.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
docker rm -f pg >/dev/null 2>&1
mkdir $MNT/pg
export PGPASSWORD=x
up() {
    local i
    for i in $(seq 150); do
        docker exec pg psql -h 127.0.0.1 -U postgres -qc 'select 1' >/dev/null 2>&1 && return 0
        sleep 2
    done
    docker logs --tail 20 pg
    return 1
}
sql() { docker exec pg psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -Atc "$1"; }
init() {
    docker run -d --name pg -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=x -e POSTGRES_INITDB_ARGS=--data-checksums \
        -v $MNT/pg:/var/lib/postgresql/data postgres:17 && up &&
        sql 'create table ledger(id bigserial primary key, body text)' &&
        docker exec -e PGPASSWORD=x pg pgbench -h 127.0.0.1 -U postgres -i -s 20 -q postgres
}
check init init || exit 1

python3 -I "$here/ledger.py" "$OUT/acked" /run/ledger.stop 2>"$OUT/ledger.err" &
writer=$!
load() { docker exec -d -e PGPASSWORD=x pg sh -c 'pgbench -h 127.0.0.1 -U postgres -n -c 8 -j 4 -T 45 postgres >/tmp/pgbench.out 2>&1'; }
# Writes go on: the count of acknowledged rows grows.
grows() {
    local before after i
    before=$(wc -l <"$OUT/acked")
    for i in $(seq 90); do
        sleep 2
        after=$(wc -l <"$OUT/acked")
        [ "$after" -gt $((before + 20)) ] && return 0
    done
    echo "acknowledged stayed at $after"
    return 1
}
rm -f /run/ledger.stop
: >>"$OUT/acked"
load
check load grows
check restart-postgres sh -c 'docker restart -t 120 pg'
check after-postgres-restart up && load && check load-after-postgres-restart grows
server_restart() { sleep 3; restart_server && grows && grows; }
check restart-nfs-server-under-load server_restart
kill_postgres() { load; sleep 5; docker kill -s KILL pg && docker start pg && up; }
check kill-postgres kill_postgres
check load-after-kill grows
touch /run/ledger.stop
wait $writer

acked_all_there() {
    sql 'select id from ledger order by id' | sort >/var/tmp/present || return 1
    sort "$OUT/acked" >/var/tmp/acked
    local lost
    lost=$(comm -23 /var/tmp/acked /var/tmp/present)
    echo "$(wc -l </var/tmp/acked) acknowledged, $(grep -c . <<<"$lost") lost: $(head -5 <<<"$lost")"
    [ -z "$lost" ] && [ -s /var/tmp/acked ]
}
check every-acknowledged-row acked_all_there
check pgbench-balances sh -c "docker exec pg psql -h 127.0.0.1 -U postgres -Atc 'select (select sum(abalance) from pgbench_accounts)=(select sum(delta) from pgbench_history) and (select sum(tbalance) from pgbench_tellers)=(select sum(delta) from pgbench_history) and (select sum(bbalance) from pgbench_branches)=(select sum(delta) from pgbench_history)' | grep -x t"
check amcheck docker exec -e PGPASSWORD=x pg pg_amcheck -h 127.0.0.1 -U postgres -d postgres --install-missing --heapallindexed
checksums() {
    docker stop -t 120 pg && docker run --rm --user postgres -v $MNT/pg:/var/lib/postgresql/data postgres:17 pg_checksums --check -D /var/lib/postgresql/data
}
check checksums checksums
no_panic() { ! docker logs pg 2>&1 | grep -m5 -E 'PANIC|could not (read|write|open|fsync|stat)|Permission denied|Stale file'; }
check no-io-errors-logged no_panic
stat -c '%a %u:%g' $MNT/pg >"$OUT/data-directory.manifest"
find $MNT/pg -printf '%y %m %U:%G\n' | sort -u >>"$OUT/data-directory.manifest"
check data-directory test -s "$OUT/data-directory.manifest"
docker rm -f pg >/dev/null 2>&1
