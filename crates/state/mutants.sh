#!/usr/bin/env bash
# Every deliberate fault must turn the model red. Usage: mutants.sh [name ...]
set -uo pipefail
cd "$(dirname "$0")/../.."
names=${*:-$(sed -n 's/^mut_\([a-z_]*\) = .*/\1/p' crates/state/Cargo.toml)}
bad=0
for m in $names; do
    # The kernels refuse to build a fault in release (audit F11). Those two
    # run unoptimized, on the scenario that forges retries.
    profile=--release only=
    case $m in identity_*) profile= only=retry ;; esac
    out=$(env ${only:+SCENARIO=$only} FIRST=1 cargo test $profile -p glidenfs-state --features "mut_$m" every -- --nocapture 2>&1)
    if [ $? -ne 0 ] && grep -q '^SCENARIO' <<<"$out"; then
        echo "RED  $m: $(grep -E '^SCENARIO' <<<"$out" | grep -vF 'red [], unreached []' |
            sed -E 's/^SCENARIO ([a-z-]+):.*(red .*)/\1 \2/' | tr '\n' ';' | head -c 420)"
        grep -m1 -E '^\s+"[a-z-]+: cycle"|panicked' <<<"$out" | head -1
    else
        echo "GREEN $m (the model missed it)"; bad=1
        grep -E 'error|panicked|TOTAL' <<<"$out" | head -5
    fi
done
exit $bad
