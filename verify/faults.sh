#!/usr/bin/env bash
# Every deliberate fault must turn its checks red. Production source holds
# none: each is a patch in crates/<crate>/faults/, named in that crate's
# faults.list, applied here to a copy of the tree. Its header lines say what
# must go red:
#   verus: refused     the prover reports errors
#   tests: a b         these kernel tests fail
#   client: a b        these client library tests fail
#   sim: a b           one of these written mount stories breaks under one of 200 schedules (sim/go.sh; runs as
#                      root, needs GNFS_THROWAWAY=1)
#   surface: a b       these wire tests fail (crates/glidenfs/tests/surface)
#   lent: phase        this phase of the lent mount test fails (crates/glidenfs/tests/lent.rs)
#   server: a b        these server tests fail
#   binary: target a b these tests of one integration test binary fail
#   model: retry       the state model fails in this scenario
#   red: <property>    ... with this property broken (one line each)
#   unreached: <name>  ... without ever reaching this witness (one line each)
#   sweep: <check>     this check of the owners sweep fails (verify/owners/sweep.sh)
#   gate: <check>      this check of the owners gate fails (verify/owners/gate.sh)
#   powercut: <flags>  the power-cut harness, given these flags, finds a RED image
#                      (verify/powercut/powercut.py, needs dm-log-writes)
#   ownercut: <flags>  the power cut under an owner, likewise (verify/powercut/ownercut.py)
# The sweep, the gate and the power cut run as root: only with GNFS_THROWAWAY=1,
# on a machine that is thrown away. Without it their faults fail, never pass.
# A patch that names none of these checks is a failure: it would turn nothing red.
# A patch that does not apply, a build that fails or a run that does not finish
# is a failure, never a red. GREEN is a verdict: the checks ran and did not
# refuse the fault. What could not be judged is a FAIL of its own word, and the
# run exits non-zero: NO-<TOOL> (cargo, verus, sudo, python3, ...) for a
# missing tool, NO-THROWAWAY for a check that needs GNFS_THROWAWAY=1, NOT-RUN
# for a run that reached no verdict. Each run is bounded (GNFS_FAULT_LIMIT seconds
# replaces every bound): one over its bound is HUNG, and a run that leaves a
# process behind fails too.
# --check runs no fault: it asks only that each one still applies and that every
# crate its run would build still compiles, tests included.
# Usage: faults.sh [--check] [name ...]
set -uo pipefail
cd "$(dirname "$0")/.."
root=$PWD
# Tests call tools in sbin, which a user's PATH may leave out.
PATH=$PATH:/usr/sbin
check=
if [ "${1:-}" = --check ]; then
    check=1
    shift
fi
# What every run calls. Without pgrep a process left behind would go unseen.
for tool in cargo tar patch setsid timeout pgrep pkill ps; do
    command -v "$tool" >/dev/null || { echo "FAIL NO-${tool^^}: $tool is not installed; no fault ran"; exit 1; }
done
lists="crates/kernels/faults.list crates/state/faults.list crates/client/faults.list crates/glidenfs/faults.list"
# shellcheck disable=SC2086 # four paths
names=${*:-$(cat $lists)}
work=$root/target/faults
rm -rf "$work/tree" && mkdir -p "$work/tree" || exit 1
tar -c --exclude=./target --exclude=./.git . | tar -x -C "$work/tree" || exit 1
# Cargo decides by mtime what to rebuild: the copy must be newer than any
# artifact an earlier run left.
find "$work/tree" -name '*.rs' -exec touch {} +
cd "$work/tree"
export CARGO_TARGET_DIR=$work/target
# One run of a fault's checks, in a session of its own: bounded, its output in a
# file (never a pipe that a process left behind could hold open), and every
# process of the session killed when it ends. Sets `out` and `status`; a run
# over its bound adds to `hung`, and what it left running to `left`.
sid=
reap() {
    [ -z "$sid" ] || sudo -n pkill -KILL -s "$sid" 2>/dev/null || pkill -KILL -s "$sid"
}
trap reap EXIT
trap 'exit 1' INT TERM HUP
bounded() {
    local limit=${GNFS_FAULT_LIMIT:-$1}
    shift
    # A background job ignores INT and QUIT, which its tests must not inherit.
    setsid env --default-signal=INT,QUIT timeout -k 10 "$limit" "$@" </dev/null >"$work/run.log" 2>&1 &
    sid=$!
    wait "$sid"
    status=$?
    out=$(<"$work/run.log")
    { [ "$status" != 124 ] && [ "$status" != 137 ]; } || hung+=" over ${limit}s;"
    # What died with its parent may still be on its way out.
    for _ in $(seq 20); do
        pgrep -s "$sid" >/dev/null || break
        sleep 0.1
    done
    left+=$(ps -o pid=,args= -s "$sid" | cut -c1-200)
    reap
    sid=
}
# The state model's verdict on one scenario: the named properties broken and
# the named witnesses unreached. A run without its SCENARIO line proved nothing.
model() {
    local scenario=$1 red unreached line want got
    red=$(sed -n 's/^red: //p' "$2")
    unreached=$(sed -n 's/^unreached: //p' "$2")
    if [ -n "$red" ]; then
        # Explore until every named property is broken.
        bounded 1200 env RED="$(paste -sd';' <<<"$red")" SCENARIO="$scenario" \
            cargo test --locked --profile mutant -p glidenfs-state every -- --nocapture
    else
        bounded 1200 env SCENARIO="$scenario" FIRST=1 \
            cargo test --locked --profile mutant -p glidenfs-state every -- --nocapture
    fi
    line=$(grep -m1 "^SCENARIO $scenario:" <<<"$out")
    if [ -z "$line" ]; then
        norun+=" the model gave no verdict on $scenario (exit $status);"
        return
    fi
    if [ "$status" = 0 ]; then
        why+=" the model did not fail in $scenario;"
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
# the faulted tree. A check that never ran is neither red nor green.
owners() {
    local script=$1 want=$2
    if ! out=$(cargo build --locked -p glidenfs --features fixture 2>&1); then
        norun+=" it does not build;"
        return
    fi
    # The gate alone runs past 15 minutes when a fault makes its waits time out.
    # No bytecode: root's cache in the copy of the tree stops the next run removing it.
    bounded 2400 sudo -n env PYTHONDONTWRITEBYTECODE=1 bash "verify/owners/$script.sh" "$CARGO_TARGET_DIR/debug"
    grep -qF "FAIL $want" <<<"$out" && return
    if grep -qF "PASS $want" <<<"$out"; then
        why+=" '$want' did not fail;"
    else
        norun+=" the $script never ran '$want' (exit $status): $(tail -3 <<<"$out" | tr '\n' ' ');"
    fi
}
# The power-cut harness must be red on a server built with the fault: exit 1,
# at least one RED image and a finished run. Its output is kept.
port=26000
powercut() {
    local name=$1 flags=$2 log=$work/powercut-$1.log
    if ! out=$(cargo build --locked --release -p glidenfs --features fixture 2>&1); then
        norun+=" it does not build;"
        return
    fi
    if [[ $flags == *--staged* ]]; then
        # The owner's creates are applied by the crate's own test binary.
        out=$(cargo test --locked --release -p glidenfs --features fixture --lib --no-run --message-format=json 2>/dev/null |
            sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)
        [ -n "$out" ] ||
            { norun+=" it does not build;"; return; }
        flags=${flags/--staged/--staged $out}
    fi
    port=$((port + 400))
    # shellcheck disable=SC2086 # the flags are words
    bounded 3600 sudo -n -E env "PATH=$PATH" python3 -B verify/powercut/powercut.py all --work "/var/tmp/pc-$name" \
        --server "$CARGO_TARGET_DIR/release/glidenfs" --variants 0 --jobs 8 --excl --max-red 4 --no-chain \
        $flags --port "$port"
    cp "$work/run.log" "$log"
    sudo -n rm -rf "/var/tmp/pc-$name"
    if [ "$status" = 1 ] && grep -q '^RED ' "$log" && grep -q '^[0-9]* jobs: ' "$log"; then
        return
    fi
    if [ "$status" = 0 ] && grep -q '^[0-9]* jobs: ' "$log"; then
        why+=" the power cut was not red;"
    else
        norun+=" the power cut did not finish (exit $status): $(tail -3 "$log" | tr '\n' ' ');"
    fi
}
# The same under an owner, served as a release serves: red means a finished run
# with a RED image and every server started.
ownercut() {
    local name=$1 flags=$2 log=$work/powercut-$1.log
    if ! out=$(cargo build --locked --release -p glidenfs 2>&1) ||
        ! out=$(sudo -n install "$CARGO_TARGET_DIR/release/glidenfs" /usr/local/bin/ 2>&1); then
        norun+=" it does not build or install;"
        return
    fi
    # shellcheck disable=SC2086 # the flags are words
    bounded 3600 sudo -n -E env "PATH=$PATH" python3 -B verify/powercut/ownercut.py --work "/var/lib/ownercut-$name" \
        --out "$work/ownercut-$name" --server /usr/local/bin/glidenfs $flags
    cp "$work/run.log" "$log"
    sudo -n rm -rf "/var/lib/ownercut-$name"
    if [ "$status" = 1 ] && grep -q '^RED ' "$log" && grep -qE '^owner power cut: .*, 0 NOT RUN$' "$log"; then
        return
    fi
    if [ "$status" = 0 ] && grep -qE '^owner power cut: .*, 0 red, 0 NOT RUN$' "$log"; then
        why+=" the owner power cut was not red;"
    else
        norun+=" the owner power cut did not finish (exit $status): $(tail -3 "$log" | tr '\n' ' ');"
    fi
}
# What the patch says of one kind of check, into `said`. Every kind is read
# through here, in both modes, so a patch that names none is known.
want() {
    said=$(sed -n "s/^$1: //p" "$patch")
    [ -z "$said" ] || named=1
    [ -n "$said" ]
}
# The packages a fault's run would build: those it touches and those its
# header names.
packages() {
    {
        sed -n 's|^+++ b/crates/\([^/]*\)/.*|\1|p' "$1" |
            while read -r dir; do sed -n 's/^name = "\(.*\)"/\1/p' "crates/$dir/Cargo.toml" | head -1; done
        grep -q '^tests: ' "$1" && echo glidenfs-kernels
        grep -q '^client: ' "$1" && echo glidenfs-client
        grep -q '^lent: ' "$1" && echo glidenfs
        grep -q '^model: ' "$1" && echo glidenfs-state
        grep -q '^client: ' "$1" && echo glidenfs-client
        grep -qE '^(surface|server|binary|sweep|gate|powercut|ownercut): ' "$1" && echo glidenfs
    } | sort -u
}
compiles() {
    local package features
    for package in $(packages "$1"); do
        features=()
        [ "$package" != glidenfs ] || features=(--features fixture)
        out=$(cargo check --locked -p "$package" "${features[@]}" --tests 2>&1) ||
            why+=" $package does not compile;"
    done
}
lent_phase() {
    bounded 900 env GNFS_LENT_ONLY="$1" cargo test --locked -p glidenfs --test lent
}
# The build can fail, or a test process die: then there is no result,
# which is neither red nor green.
ran() {
    grep -q '^test result' <<<"$out" && return
    norun+=" the tests did not run: $(tail -3 <<<"$out" | tr '\n' ' ');"
    return 1
}
# Each named test must have failed. A missing failure is a verdict only if the
# run reached a result.
failed() {
    local test missing=
    for test in $1; do
        grep -qxF "test $test ... FAILED" <<<"$out" || missing+=" $test did not fail;"
    done
    [ -z "$missing" ] || ! ran || why+=$missing
}
# What a fault's checks call beyond what every run does, as the word of the
# first one missing; nothing if all are here.
kinds() { grep -qE "^($1): " "$patch"; }
lacks() {
    local tool
    # Read whole first: grep leaving a pipe early would fail it under pipefail.
    if kinds verus && ! grep -qE '^ +verus( |$)' <<<"$(cargo --list)"; then
        echo "VERUS: cargo verus is not installed"
        return
    fi
    if kinds 'sim|sweep|gate|powercut|ownercut' && [ "${GNFS_THROWAWAY:-}" != 1 ]; then
        echo "THROWAWAY: needs root on a machine that is thrown away (GNFS_THROWAWAY=1)"
        return
    fi
    if kinds 'sim|surface|server|binary|lent|sweep|gate|powercut|ownercut' && ! sudo -n true 2>/dev/null; then
        echo "SUDO: sudo -n does not work here"
        return
    fi
    if kinds 'server|binary|powercut|ownercut' && ! command -v python3 >/dev/null; then
        echo "PYTHON3: python3 is not installed"
    fi
}
# Each lent phase as it is without any bug, run once: a phase that fails by
# itself turns a fault red that nothing catches.
declare -A clean
bad=0 checked=0
for name in $names; do
    checked=$((checked + 1))
    hung=
    left=
    patch=$(ls "$root"/crates/*/faults/"$name".patch 2>/dev/null)
    if [ -z "$check" ] && [ -n "$patch" ]; then
        missing=$(lacks)
        if [ -n "$missing" ]; then
            echo "FAIL NO-${missing%%:*} $name:${missing#*:}"
            bad=1
            continue
        fi
    fi
    phase=$([ -z "$patch" ] || sed -n 's/^lent: //p' "$patch")
    if [ -n "$phase" ] && [ -z "$check" ] && [ -z "${clean[$phase]-}" ]; then
        lent_phase "$phase"
        if [ "$status" = 0 ]; then clean[$phase]=green; else
            clean[$phase]=red
            echo "the lent phase $phase is not green without a bug:"
            tail -20 <<<"$out"
        fi
    fi
    # No fuzz: a fault applies at its own context, or not at all.
    applied=
    # Tried first: a patch that fails halfway would leave the tree changed.
    if [ -z "$patch" ] || ! applied=$(patch -p1 -F0 --dry-run -i "$patch" 2>&1) ||
        ! applied=$(patch -p1 -F0 --no-backup-if-mismatch -i "$patch" 2>&1); then
        echo "FAIL $name: does not apply: ${applied:-no patch}"
        [ -n "$check" ] || exit 1
        bad=1
        continue
    fi
    grep offset <<<"$applied" | sed "s/^/  $name: /"
    why=
    norun=
    out=
    named=
    if want verus && [ -z "$check" ]; then
        bounded 1500 env CARGO_TARGET_DIR="$work/verus" RUSTFLAGS= RUSTUP_TOOLCHAIN=1.99.1 \
            cargo verus verify --locked -p glidenfs-kernels
        if ! grep -q 'verification results::' <<<"$out"; then
            norun+=" verus gave no verification results (exit $status);"
        else
            { [ "$status" != 0 ] && [ "$said" = refused ] &&
                grep -qE 'verification results::.* [1-9][0-9]* errors' <<<"$out"; } ||
                why+=" verus did not refuse it;"
        fi
    fi
    if want tests && [ -z "$check" ]; then
        bounded 1500 cargo test --locked -p glidenfs-kernels --tests --no-fail-fast -- $said
        failed "$said"
    fi
    if want client && [ -z "$check" ]; then
        bounded 1500 cargo test --locked -p glidenfs-client --lib --no-fail-fast -- $said
        failed "$said"
    fi
    if want sim && [ -z "$check" ]; then
        stories=()
        for story in $said; do stories+=("$PWD/$story"); done
        bounded 1800 sim/go.sh mount seeds 200 "${stories[@]}"
        if ! grep -q '^  BREAKS ' <<<"$out"; then
            if grep -q '^STORY .*: 200 schedules' <<<"$out"; then
                why+=" no story broke;"
            else
                norun+=" no story was played (exit $status): $(tail -3 <<<"$out" | tr '\n' ' ');"
            fi
        fi
    fi
    if want surface && [ -z "$check" ]; then
        bounded 1500 cargo test --locked -p glidenfs --test surface --no-fail-fast
        failed "$said"
    fi
    if want lent && [ -z "$check" ]; then
        if [ "${clean[$said]-}" != green ]; then
            norun+=" the lent phase $said is not green without the bug;"
        else
            lent_phase "$said"
            if [ "$status" = 0 ]; then
                why+=" the lent phase $said did not fail;"
            elif ! grep -q 'the mount test ended' <<<"$out"; then
                norun+=" the lent phase $said did not run (exit $status);"
            fi
        fi
    fi
    if want server && [ -z "$check" ]; then
        # The tests' private trees rely on this umask. The target's own tmp stays open:
        # mount tests walk it as other ids.
        mkdir -p "$CARGO_TARGET_DIR/tmp"
        bounded 1500 bash -c 'umask 077; exec "$@"' server cargo test --locked -p glidenfs --features fixture \
            --lib --no-fail-fast -- --exact $said
        ran && for test in $said; do
            grep -qxF "test $test ... FAILED" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    if want binary && [ -z "$check" ]; then
        read -r target tests <<<"$said"
        mkdir -p "$CARGO_TARGET_DIR/tmp"
        package=(-p glidenfs --features fixture)
        only=()
        # The models are test binaries of the kernels. Only the named scenarios
        # run: under a fault another one may explore without end.
        if [ -e "crates/kernels/tests/$target.rs" ] || [ -d "crates/kernels/tests/$target" ]; then
            package=(-p glidenfs-kernels)
            # shellcheck disable=SC2206 # the tests are words
            only=(-- --exact $tests)
        fi
        bounded 1500 bash -c 'umask 077; exec "$@"' binary cargo test --locked "${package[@]}" \
            --test "$target" --no-fail-fast "${only[@]}"
        ran && for test in $tests; do
            grep -qE "test $test \.\.\. .*FAILED|^    $test$" <<<"$out" || why+=" $test did not fail;"
        done
    fi
    if want model && [ -z "$check" ]; then
        model "$said" "$patch"
    fi
    for script in sweep gate; do
        if want "$script" && [ -z "$check" ]; then
            owners "$script" "$said"
        fi
    done
    if want powercut && [ -z "$check" ]; then
        powercut "$name" "$said"
    fi
    if want ownercut && [ -z "$check" ]; then
        ownercut "$name" "$said"
    fi
    [ -z "$check" ] || compiles "$patch"
    if [ -z "$named" ]; then
        echo "FAIL $name: says nothing that must go red"
        bad=1
    elif [ -n "$hung" ]; then
        # Neither red nor green: what did not end proved nothing.
        echo "FAIL $name: HUNG$hung"
        tail -20 <<<"$out"
        bad=1
    elif [ -n "$norun" ]; then
        echo "FAIL NOT-RUN $name:$norun$why"
        grep -m5 -A8 -E '^error' <<<"$out"
        bad=1
    elif [ -z "$why" ]; then
        if [ -n "$check" ]; then echo "ok   $name"; else echo "RED  $name"; fi
    else
        if [ -n "$check" ]; then echo "FAIL $name:$why"; else echo "GREEN $name:$why"; fi
        grep -m5 -A8 -E '^error' <<<"$out"
        bad=1
    fi
    if [ -n "$left" ]; then
        echo "FAIL $name: processes outlived the run (now killed):"
        echo "$left"
        bad=1
    fi
    patch -p1 -F0 -R --no-backup-if-mismatch -s -i "$patch" || exit 1
done
[ -z "$check" ] || echo "checked $checked faults in ${SECONDS}s: $([ $bad = 0 ] && echo all apply and compile || echo BROKEN)"
exit $bad
