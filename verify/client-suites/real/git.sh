#!/usr/bin/env bash
# git as an ordinary user: clone, commit, gc, fsck, with the server restarted in
# the middle of the commits; then n=30 timings of a commit and a clone.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
runs=${RUNS:-30}
[ -d /var/tmp/git.git ] || git clone -q --bare https://github.com/git/git.git /var/tmp/git.git || exit 1
[ -d /var/tmp/express.git ] || git clone -q --bare https://github.com/expressjs/express.git /var/tmp/express.git || exit 1
chmod -R a+rX /var/tmp/git.git /var/tmp/express.git
mkdir -p /var/tmp/home-1000 && printf '[user]\n name=t\n email=t@invalid\n[safe]\n directory=*\n' >/var/tmp/home-1000/.gitconfig
chown -R 1000:1000 /var/tmp/home-1000
mkdir $MNT/git && chown 1000:1000 $MNT/git
u() { as 1000 1000 - "$@"; }
repo=$MNT/git/repo

check clone u git clone -q --no-local /var/tmp/git.git $repo

commits() {
    : >"$OUT/made"
    local i restart=
    for i in $(seq 120); do
        if [ $i = 40 ]; then
            restart_server &
            restart=$!
        fi
        u sh -ec "cd $repo; for j in 1 2 3 4 5 6 7 8; do echo $i-\$j >c-$i-\$j; done; git add .; git -c gc.auto=0 commit -qm c$i; git rev-parse HEAD" >>"$OUT/made" || return 1
    done
    wait $restart
}
check commits-across-restart commits
check gc u git -C $repo gc -q
check fsck u git -C $repo fsck --full --strict
echo 3 >/proc/sys/vm/drop_caches
every_commit_is_there() {
    [ "$(wc -l <"$OUT/made")" = 120 ] || return 1
    while read -r sha; do u git -C $repo merge-base --is-ancestor "$sha" HEAD || { echo "lost $sha"; return 1; }; done <"$OUT/made"
    [ -z "$(u git -C $repo status --porcelain)" ] || { u git -C $repo status --porcelain | head; return 1; }
}
check every-commit-is-there every_commit_is_there
# Owners and modes of the whole repository; contents are fsck's.
manifest $repo --no-content . --skip '^\.git/(objects|logs)(/|$)' >"$OUT/clone.manifest"
check all-owned-by-the-user bash -c "! find $repo ! -user 1000 -o ! -group 1000 | head -5 | grep ."

timed() { # name command...
    local name=$1 t0 t1
    shift
    t0=$(date +%s%N)
    u "$@" >/dev/null || return 1
    t1=$(date +%s%N)
    echo $(((t1 - t0) / 1000000)) >>"$OUT/ms-$name"
}
speed() {
    rm -f "$OUT"/ms-*
    u git clone -q --no-local /var/tmp/express.git $MNT/git/work || return 1
    local i
    for i in $(seq "$runs"); do
        timed commit20 sh -ec "cd $MNT/git/work; for j in \$(seq 20); do echo $i-\$j >s-$i-\$j; done; git add .; git -c gc.auto=0 commit -qm s$i" || return 1
        timed clone git clone -q --no-local /var/tmp/express.git $MNT/git/clone-$i || return 1
    done
    for f in "$OUT"/ms-*; do
        sort -n "$f" | awk -v name="${f##*/ms-}" '{a[NR]=$1} END {printf "%s n=%d p50=%dms p95=%dms\n", name, NR, a[int((NR+1)/2)], a[int(NR*0.95+0.5)]}'
    done | tee "$OUT/speed"
}
check speed speed
