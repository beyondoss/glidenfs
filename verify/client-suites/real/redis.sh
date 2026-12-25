#!/usr/bin/env bash
# The official Redis image with its append-only file on the mount, appendfsync
# everysec and always: killed -9 under load, the NFS server restarted under
# load, killed again. Every acknowledged SET must be there after a fresh mount.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
up() {
    local i
    for i in $(seq 150); do
        docker exec redis redis-cli ping 2>/dev/null | grep -q PONG && return 0
        sleep 1
    done
    docker logs --tail 5 redis
    return 1
}
start() { # policy
    docker rm -f redis >/dev/null 2>&1
    docker run -d --name redis --network host -v $MNT/redis-$1:/data redis:8 \
        redis-server --bind 127.0.0.1 --save '' --appendonly yes --appendfsync $1 --auto-aof-rewrite-min-size 1mb >/dev/null && up
}
grows() {
    local before i
    before=$(wc -l <"$OUT/acked-$1")
    for i in $(seq 120); do
        sleep 1
        [ "$(wc -l <"$OUT/acked-$1")" -gt $((before + 500)) ] && return 0
    done
    echo "acknowledged stayed at $before"
    return 1
}
faults() { # policy
    grows $1 && sleep 5 && docker kill -s KILL redis >/dev/null && docker start redis >/dev/null && up && grows $1 &&
        restart_server && grows $1 && sleep 5 && docker kill -s KILL redis >/dev/null && docker start redis >/dev/null && up && grows $1
}
after() { # policy
    docker rm -f redis >/dev/null && remount && start $1 && python3 -I "$here/redis.py" check "$OUT/acked-$1"
}
for policy in everysec always; do
    mkdir $MNT/redis-$policy
    rm -f /run/redis.stop
    : >"$OUT/acked-$policy"
    check start-$policy start $policy || continue
    python3 -I "$here/redis.py" load "$OUT/acked-$policy" /run/redis.stop &
    writer=$!
    check kill-and-restart-$policy faults $policy
    touch /run/redis.stop
    wait $writer
    check every-acknowledged-set-$policy after $policy
    cat "$OUT/every-acknowledged-set-$policy.log"
    docker rm -f redis >/dev/null 2>&1
done
