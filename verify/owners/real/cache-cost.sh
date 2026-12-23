#!/usr/bin/env bash
# What lookupcache=none costs: git status, find and npm ci, n=30 each, with the
# default mount and with lookupcache=none, on the same tree.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
runs=${RUNS:-30}
[ -d /var/tmp/express.git ] || git clone -q --bare https://github.com/expressjs/express.git /var/tmp/express.git || exit 1
chmod -R a+rX /var/tmp/express.git
mkdir -p /var/tmp/home-1000 && printf '[safe]\n directory=*\n' >/var/tmp/home-1000/.gitconfig && chown -R 1000:1000 /var/tmp/home-1000
u() { as 1000 1000 - "$@"; }
mkdir $MNT/cost && chown 1000:1000 $MNT/cost
project=$MNT/cost/express
u git clone -q -b v5.1.0 /var/tmp/express.git $project || exit 1
if [ ! -e /var/tmp/express-lock.json ]; then
    u sh -c "cd $project && npm install --package-lock-only --no-audit --no-fund" && cp $project/package-lock.json /var/tmp/express-lock.json
fi
u cp /var/tmp/express-lock.json $project/package-lock.json
u sh -c "cd $project && npm ci --no-audit --no-fund" >/dev/null || exit 1
base=$OPTS
measure() { # mode name command
    local i t0
    u sh -c "cd $project && $3" >/dev/null || return 1
    for i in $(seq "$runs"); do
        t0=$(date +%s%N)
        u sh -c "cd $project && $3" >/dev/null 2>&1 || return 1
        echo $((($(date +%s%N) - t0) / 1000000))
    done | sort -n | awk -v n="$1 $2" '{a[NR]=$1} END {printf "%s n=%d p50=%dms p95=%dms\n", n, NR, a[int((NR+1)/2)], a[int(NR*0.95+0.5)]}' | tee -a "$OUT/speed"
}
for mode in default none; do
    OPTS=$base
    [ $mode = none ] && OPTS=$base,lookupcache=none
    cd /
    check remount-$mode remount || exit 1
    grep " $MNT " /proc/mounts >>"$OUT/mounts"
    check git-status-$mode measure $mode git-status 'git status --porcelain'
    check find-$mode measure $mode find 'find . -newer package.json'
    check npm-ci-$mode measure $mode npm-ci 'npm ci --offline --no-audit --no-fund'
done
cat "$OUT/speed"
