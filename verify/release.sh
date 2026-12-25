#!/usr/bin/env bash
# The one way the release of the server is built: static-pie, so that an idle
# volume pays for no shared library (ASLR stays). Then the built files are asked
# whether they are that. A build with `krb5i` is not made here: it needs the
# system's Kerberos library and stays dynamic.
#
#   verify/release.sh              build and check
#   verify/release.sh check DIR    check the binaries in DIR
set -euo pipefail

check() {
    local bin file header programs dynamic
    for bin in glidenfs glidenfs-prepare; do
        file=$1/$bin
        header=$(LC_ALL=C readelf -hW "$file")
        programs=$(LC_ALL=C readelf -lW "$file")
        dynamic=$(LC_ALL=C readelf -dW "$file")
        grep -qE 'Type: +DYN' <<<"$header" || { echo "FAIL $file: not position independent"; return 1; }
        grep -qE 'FLAGS_1.*PIE' <<<"$dynamic" || { echo "FAIL $file: not a PIE"; return 1; }
        ! grep -q INTERP <<<"$programs" || { echo "FAIL $file: asks for a dynamic loader"; return 1; }
        ! grep -q '(NEEDED)' <<<"$dynamic" || { echo "FAIL $file: needs a shared library"; return 1; }
        echo "PASS $file: static-pie"
    done
}

if [ "${1:-}" = check ]; then
    check "${2:?usage: release.sh check DIR}"
    exit
fi
cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
# With `--target`, the flag reaches the server and not what runs at build time.
unset CARGO_ENCODED_RUSTFLAGS
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" \
    cargo build --locked --release --target "$host" -p glidenfs -p glidenfs-prepare
check "${CARGO_TARGET_DIR:-target}/$host/release"
