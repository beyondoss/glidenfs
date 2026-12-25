#!/usr/bin/env bash
# npm installs a real project (express, locked) as an ordinary user and runs its
# tests; then two users work in one setgid, sticky directory.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
[ -d /var/tmp/express.git ] || git clone -q --bare https://github.com/expressjs/express.git /var/tmp/express.git || exit 1
chmod -R a+rX /var/tmp/express.git
mkdir -p /var/tmp/home-1000 && chown 1000:1000 /var/tmp/home-1000
printf '[safe]\n directory=*\n' >/var/tmp/home-1000/.gitconfig
u() { as 1000 1000 - "$@"; }
if [ ! -e /var/tmp/express-lock.json ]; then
    rm -rf /var/tmp/lock && u git clone -q -b v5.1.0 /var/tmp/express.git /var/tmp/lock &&
        (cd /var/tmp/lock && u npm install --package-lock-only --no-audit --no-fund) &&
        cp /var/tmp/lock/package-lock.json /var/tmp/express-lock.json || exit 1
fi
mkdir $MNT/npm && chown 1000:1000 $MNT/npm
project=$MNT/npm/express
check npm-clone u git clone -q -b v5.1.0 /var/tmp/express.git $project
u cp /var/tmp/express-lock.json $project/package-lock.json
check npm-ci u sh -c "cd $project && npm ci --no-audit --no-fund"
echo 3 >/proc/sys/vm/drop_caches
manifest $project/node_modules >"$OUT/npm-ci.manifest"
# Some tests depend on the node version, so the outcome is what must be equal:
# how many pass and which fail.
suite() {
    u sh -c "cd $project && npm test" >"$OUT/npm-test.run" 2>&1
    {
        grep -oE '^ +[0-9]+ (passing|failing|pending)' "$OUT/npm-test.run"
        grep -E '^  [0-9]+\) ' "$OUT/npm-test.run"
    } >"$OUT/npm-test.manifest"
    cat "$OUT/npm-test.manifest"
    [ "$(awk "/passing/ {n=\$1} END {print n+0}" "$OUT/npm-test.manifest")" -gt 1000 ]
}
check npm-test suite

shared=$MNT/shared
mkdir $shared && chown 0:3000 $shared && chmod 3775 $shared
check shared-directory python3 -I "$here/shared.py" $shared "$OUT/shared-directory.manifest"
