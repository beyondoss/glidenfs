#!/usr/bin/env bash
# As an ordinary user, everything on the mount: a Python venv, pip install and a
# real project's tests (click); a parallel Rust build and its tests (ripgrep).
# Then every file, read back from a fresh mount, is what this client wrote.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
[ -d /var/tmp/click.git ] || git clone -q --bare https://github.com/pallets/click.git /var/tmp/click.git || exit 1
[ -d /var/tmp/ripgrep.git ] || git clone -q --bare https://github.com/BurntSushi/ripgrep.git /var/tmp/ripgrep.git || exit 1
chmod -R a+rX /var/tmp/click.git /var/tmp/ripgrep.git
mkdir -p /var/tmp/home-1000 && printf '[safe]\n directory=*\n' >/var/tmp/home-1000/.gitconfig && chown -R 1000:1000 /var/tmp/home-1000
mkdir $MNT/build && chown 1000:1000 $MNT/build
u() { as 1000 1000 - env CARGO_HOME=$MNT/build/cargo-home sh -c "cd $MNT/build && $1"; }
step() { # item command
    local t0=$(date +%s) rc=0
    check $1 u "$2" || rc=1
    echo "$1 $(($(date +%s) - t0))s" >>"$OUT/speed"
    return $rc
}
step venv 'python3 -m venv venv && git clone -q -b 8.1.8 /var/tmp/click.git click'
step pip-install './venv/bin/pip install -q -e ./click "pytest<9"'
step python-tests 'cd click && ../venv/bin/python -m pytest -q -p no:cacheprovider'
tail -1 "$OUT/python-tests.log" | sed 's/ in [0-9.]*s.*//' >"$OUT/python-tests.manifest"
step cargo-fetch 'git clone -q -b 14.1.1 /var/tmp/ripgrep.git rg && cd rg && cargo fetch -q'
step cargo-build-j8 'cd rg && cargo build -j 8'
step cargo-test-j8 'cd rg && cargo test -j 8'
grep '^test result' "$OUT/cargo-test-j8.log" | sed 's/finished in.*//' >"$OUT/cargo-test-j8.manifest"
hashes() { (cd $MNT/build && find . -type f -print0 | sort -z | xargs -0 sha256sum); }
hashes >/var/tmp/build.before
# BREAK=readback changes a file afterwards, to show the comparison can fail.
[ "${BREAK:-}" = readback ] && echo >>$MNT/build/venv/pyvenv.cfg
read_back() { remount && hashes >/var/tmp/build.after && diff /var/tmp/build.before /var/tmp/build.after >/var/tmp/build.diff || { echo "$(grep -c '^>' /var/tmp/build.diff) files read back differently"; head -4 /var/tmp/build.diff; return 1; }; }
check read-back-from-a-fresh-mount read_back
step rerun-after-remount 'cd rg && ./target/debug/rg -c fn crates/core/main.rs'
cat "$OUT/speed"
