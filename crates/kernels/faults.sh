#!/usr/bin/env bash
# Every deliberate fault must turn its checks red. Production source holds
# none: each is a patch in faults/, named in faults.list, applied here to a
# copy of the tree. Its header lines say what must go red:
#   verus: refused     the prover reports errors
#   tests: a b         these kernel tests fail
#   model: retry       the state model fails in this scenario
# Usage: faults.sh [name ...]
set -uo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
names=${*:-$(cat crates/kernels/faults.list)}
work=$root/target/faults
rm -rf "$work/tree" && mkdir -p "$work/tree" || exit 1
tar -c --exclude=./target --exclude=./.git . | tar -x -C "$work/tree" || exit 1
# Cargo decides by mtime what to rebuild: the copy must be newer than any
# artifact an earlier run left.
find "$work/tree" -name '*.rs' -exec touch {} +
cd "$work/tree"
export CARGO_TARGET_DIR=$work/target
bad=0
for name in $names; do
    patch=$root/crates/kernels/faults/$name.patch
    # No fuzz: a fault applies at its own context, or not at all.
    if ! applied=$(patch -p1 -F0 --no-backup-if-mismatch -i "$patch" 2>&1); then
        echo "FAIL $name: does not apply: $applied"
        exit 1
    fi
    grep offset <<<"$applied" | sed "s/^/  $name: /"
    why=
    if grep -qx 'verus: refused' "$patch"; then
        out=$(CARGO_TARGET_DIR=$work/verus RUSTFLAGS= RUSTUP_TOOLCHAIN=1.99.1 \
            cargo verus verify --locked -p glidenfs-kernels 2>&1)
        { [ $? -ne 0 ] && grep -qE 'verification results::.* [1-9][0-9]* errors' <<<"$out"; } ||
            why+=" verus did not refuse it;"
    fi
    tests=$(sed -n 's/^tests: //p' "$patch")
    if [ -n "$tests" ]; then
        out=$(cargo test --locked -p glidenfs-kernels --tests --no-fail-fast 2>&1)
        for test in $tests; do
            grep -qxF "test $test ... FAILED" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    scenario=$(sed -n 's/^model: //p' "$patch")
    if [ -n "$scenario" ]; then
        out=$(SCENARIO=$scenario FIRST=1 cargo test --locked --profile mutant -p glidenfs-state every -- --nocapture 2>&1)
        { [ $? -ne 0 ] && grep -q '^SCENARIO' <<<"$out"; } || why+=" the model missed it;"
    fi
    if [ -z "$why" ]; then
        echo "RED  $name"
    else
        echo "GREEN $name:$why"
        grep -m5 -E '^error' <<<"$out"
        bad=1
    fi
    patch -p1 -F0 -R --no-backup-if-mismatch -s -i "$patch" || exit 1
done
exit $bad
