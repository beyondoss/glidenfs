#!/usr/bin/env bash
# Every deliberate fault must turn its checks red. Production source holds
# none: each is a patch in crates/<crate>/faults/, named in that crate's
# faults.list, applied here to a copy of the tree. Its header lines say what
# must go red:
#   verus: refused     the prover reports errors
#   tests: a b         these kernel tests fail
#   surface: a b       these wire tests fail (crates/glidenfs/tests/surface)
#   server: a b        these server tests fail, under the disposable Kerberos realm
#   krb5: target a b   these tests of one integration test binary fail, under that realm
#   model: retry       the state model fails in this scenario
#   red: <property>    ... with this property broken (one line each)
#   unreached: <name>  ... without ever reaching this witness (one line each)
#   sweep: <check>     this check of the owners sweep fails (verify/owners/sweep.sh)
#   gate: <check>      this check of the owners gate fails (verify/owners/gate.sh)
# The sweep and the gate run as root and write /srv and /usr/local/bin: only
# with GNFS_THROWAWAY=1, on a machine that is thrown away. Without it their
# faults fail, never pass.
# A patch that does not apply, a build that fails or a run that does not finish
# is a failure, never a red.
# Usage: faults.sh [name ...]
set -uo pipefail
cd "$(dirname "$0")/.."
root=$PWD
names=${*:-$(cat crates/kernels/faults.list crates/state/faults.list crates/glidenfs/faults.list)}
work=$root/target/faults
rm -rf "$work/tree" && mkdir -p "$work/tree" || exit 1
tar -c --exclude=./target --exclude=./.git . | tar -x -C "$work/tree" || exit 1
# Cargo decides by mtime what to rebuild: the copy must be newer than any
# artifact an earlier run left.
find "$work/tree" -name '*.rs' -exec touch {} +
cd "$work/tree"
export CARGO_TARGET_DIR=$work/target
# The state model's verdict on one scenario: the named properties broken and
# the named witnesses unreached. A run without its SCENARIO line proved nothing.
model() {
    local scenario=$1 red unreached out line status want got
    red=$(sed -n 's/^red: //p' "$2")
    unreached=$(sed -n 's/^unreached: //p' "$2")
    if [ -n "$red" ]; then
        # Explore until every named property is broken.
        out=$(RED=$(paste -sd';' <<<"$red") SCENARIO=$scenario timeout 1200 \
            cargo test --locked --profile mutant -p glidenfs-state every -- --nocapture 2>&1)
    else
        out=$(SCENARIO=$scenario FIRST=1 timeout 1200 \
            cargo test --locked --profile mutant -p glidenfs-state every -- --nocapture 2>&1)
    fi
    status=$?
    line=$(grep -m1 "^SCENARIO $scenario:" <<<"$out")
    if [ "$status" = 0 ] || [ "$status" = 124 ] || [ -z "$line" ]; then
        why+=" the model did not fail in $scenario (exit $status);"
        grep -m5 -E '^error' <<<"$out"
        return
    fi
    got=${line#*, red [}
    got=${got%%], unreached*}
    while IFS= read -r want; do
        [ -z "$want" ] || grep -qF "\"$want\"" <<<"$got" || why+=" '$want' held;"
    done <<<"$red"
    got=${line#*, unreached [}
    while IFS= read -r want; do
        [ -z "$want" ] || grep -qF "\"$want\"" <<<"$got" || why+=" '$want' was reached;"
    done <<<"$unreached"
}
# One named check of the owners sweep or gate must fail on binaries built from
# the faulted tree. A check that never ran is not red.
owners() {
    local script=$1 want=$2
    if [ "${GNFS_THROWAWAY:-}" != 1 ]; then
        why+=" needs root on a machine that is thrown away (GNFS_THROWAWAY=1);"
        return
    fi
    if ! out=$(cargo build --locked -p glidenfs --features fixture,krb5i 2>&1 &&
        cargo build --locked -p glidenfs-prepare 2>&1); then
        why+=" it does not build;"
        return
    fi
    out=$(timeout 900 sudo -n bash "verify/owners/$script.sh" "$CARGO_TARGET_DIR/debug" 2>&1)
    grep -qF "FAIL $want" <<<"$out" || why+=" '$want' did not fail;"
}
bad=0
for name in $names; do
    patch=$(ls "$root"/crates/*/faults/"$name".patch 2>/dev/null)
    # No fuzz: a fault applies at its own context, or not at all.
    if [ -z "$patch" ] || ! applied=$(patch -p1 -F0 --no-backup-if-mismatch -i "$patch" 2>&1); then
        echo "FAIL $name: does not apply: ${applied:-no patch}"
        exit 1
    fi
    grep offset <<<"$applied" | sed "s/^/  $name: /"
    why=
    out=
    if grep -qx 'verus: refused' "$patch"; then
        out=$(CARGO_TARGET_DIR=$work/verus RUSTFLAGS= RUSTUP_TOOLCHAIN=1.99.1 \
            cargo verus verify --locked -p glidenfs-kernels 2>&1)
        { [ $? -ne 0 ] && grep -qE 'verification results::.* [1-9][0-9]* errors' <<<"$out"; } ||
            why+=" verus did not refuse it;"
    fi
    tests=$(sed -n 's/^tests: //p' "$patch")
    if [ -n "$tests" ]; then
        out=$(cargo test --locked -p glidenfs-kernels --tests --no-fail-fast -- $tests 2>&1)
        for test in $tests; do
            grep -qxF "test $test ... FAILED" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    tests=$(sed -n 's/^surface: //p' "$patch")
    if [ -n "$tests" ]; then
        out=$(cargo test --locked -p glidenfs --test surface --no-fail-fast 2>&1)
        for test in $tests; do
            grep -qxF "test $test ... FAILED" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    server=$(sed -n 's/^server: //p' "$patch")
    if [ -n "$server" ]; then
        out=$(bash verify/kerberos.sh cargo test --locked -p glidenfs --features krb5i,fixture \
            --lib --no-fail-fast -- --exact $server 2>&1)
        for test in $server; do
            grep -qxF "test $test ... FAILED" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    read -r target tests <<<"$(sed -n 's/^krb5: //p' "$patch")"
    if [ -n "$target" ]; then
        out=$(bash verify/kerberos.sh cargo test --locked -p glidenfs --features krb5i,fixture \
            --test "$target" --no-fail-fast 2>&1)
        for test in $tests; do
            grep -qE "test $test \.\.\. .*FAILED|^    $test$" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    scenario=$(sed -n 's/^model: //p' "$patch")
    [ -z "$scenario" ] || model "$scenario" "$patch"
    for script in sweep gate; do
        want=$(sed -n "s/^$script: //p" "$patch")
        [ -z "$want" ] || owners "$script" "$want"
    done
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
