#!/usr/bin/env bash
# Run pinned pynfs against two fresh, local, disposable fixtures.
# Only --cross-fs retries the rejected CLI with a private path adapter.
set -euo pipefail
umask 077
minor=1
case_arg=()
root=$(cd "$(dirname "$0")/.." && pwd)
if (( EUID == 0 )); then echo "Run unprivileged" >&2; exit 2; fi
if [[ ${1:-} == --verifier ]]; then
    verify=$(realpath -e "${2:?expected a trusted verifier binary}")
    [[ -f $verify && -x $verify ]] || { echo "Expected a verifier executable" >&2; exit 2; }
    shift 2
else
    verify=$(cd "$root" && cargo build --locked -p glidenfs-verify >&2 &&
        realpath -e "${CARGO_TARGET_DIR:-target}/debug/glidenfs-verify")
fi
hash=$(sha256sum < "$verify")
echo "pynfs verifier ${hash%% *}"
if [[ ${1:-} == --case ]]; then
    route=$("$verify" suite route "${2:-}")
    read -r -a options <<<"$route"
    shift 2
    set -- "${options[@]}" "$@"
fi
selection=cases
comparison=compare
seeded=0
driver_seconds=180
traffic=()
if [[ ${1:-} == --conditional || ${1:-} == --minor-two || ${1:-} == --independent ]]; then
    [[ $("$verify" suite route "${2:-}") == "$1 ${2:-}" ]] || exit 2
    case_arg=("$2")
    selection=probe
    comparison=compare-probe
    traffic=(--showtraffic)
    seeded=6
    if [[ $1 == --independent ]]; then traffic+=(--force); fi
    if [[ $1 == --minor-two ]]; then minor=2; fi
    if [[ $2 == CALLBACK1 ]]; then driver_seconds=300; fi
    shift 2
elif [[ ${1:-} == --special ]]; then
    selection=special-cases
    comparison=compare-special
    traffic=(--showtraffic --nocleanup)
    seeded=5
    shift
elif [[ ${1:-} == --special-nodes ]]; then
    selection=special-node-cases
    comparison=compare-special-nodes
    traffic=(--showtraffic)
    # Both servers require disposable nodev guests and the clean-tree witness.
    seeded=3
    shift
elif [[ ${1:-} == --identity ]]; then
    selection=identity-cases
    comparison=compare-identity
    traffic=(--showtraffic)
    seeded=6
    shift
elif [[ ${1:-} == --protection ]]; then
    selection=protection-cases
    comparison=compare-protection
    traffic=(--showtraffic)
    seeded=6
    shift
elif [[ ${1:-} == --cross-fs ]]; then
    selection=cross-fs-cases
    comparison=compare-cross-fs
    traffic=(--showtraffic --usespecial=/v000)
    seeded=6
    shift
elif [[ ${1:-} == --tree ]]; then
    selection='tree-cases'
    comparison=compare-tree
    seeded=3
    shift
elif [[ ${1:-} == --courtesy ]]; then
    selection=courtesy-cases
    comparison=compare-courtesy
    [[ ${2:-} == COUR1 || ${2:-} == COUR7 ]] || { echo "Expected COUR1 or COUR7" >&2; exit 2; }
    case_arg=("$2")
    driver_seconds=300
    seeded=6
    traffic=(--showtraffic)
    shift 2
elif [[ ${1:-} == --reboot ]]; then
    selection=reboot-cases
    comparison=compare-reboot
    driver_seconds=300
    if [[ ${2:-} == REBT* ]]; then
        case_arg=("$2")
        shift
    else
        case_arg=(REBT1)
    fi
    seeded=4
    traffic=(--showtraffic --serverhelper=../../reboot)
    shift
elif [[ ${1:-} == --utf8 ]]; then
    selection=utf8-cases
    comparison=compare-utf8
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --xdr ]]; then
    selection=xdr-cases
    comparison=compare-xdr
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --session-limits ]]; then
    selection=session-limit-cases
    comparison=compare-session-limits
    # Run both sides in disposable guests without a seeded tree.
    seeded=6
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --session-errors ]]; then
    selection=session-error-cases
    comparison=compare-session-errors
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --errors ]]; then
    selection=error-cases
    comparison=compare-errors
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --callback-parameters ]]; then
    selection=callback-parameter-cases
    comparison=compare-callback-parameters
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --callbacks ]]; then
    selection=callback-cases
    comparison=compare-callbacks
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --binding ]]; then
    selection=binding-cases
    comparison=compare-binding
    traffic=(--showtraffic)
    shift
elif [[ ${1:-} == --lease ]]; then
    selection=lease-cases
    comparison=compare-lease
    # Five sleeps of one advertised lease plus ten seconds.
    driver_seconds=660
    shift
elif [[ ${1:-} == --extended ]]; then
    selection=extended-cases
    comparison=compare-extended
    seeded=2
    shift
elif [[ ${1:-} == --expanded ]]; then
    selection=expanded-cases
    comparison=compare-expanded
    seeded=1
    shift
elif [[ ${1:-} == --baseline ]]; then
    selection=baseline-cases
    comparison=compare-baseline
    shift
fi
if (( $# < 1 || $# > 2 || EUID == 0 )); then
    echo "usage: bash verify/pynfs.sh [--verifier TRUSTED_VERIFIER_BINARY] [--case ID|--baseline|--expanded|--extended|--tree|--identity|--protection|--cross-fs|--special|--special-nodes|--reboot [REBT_ID]|--errors|--utf8|--xdr|--session-errors|--session-limits|--lease|--courtesy COUR_ID|--callbacks|--callback-parameters|--binding] PYNFS_GIT_DIR [TRUSTED_CANDIDATE_BINARY] (unprivileged)" >&2
    exit 2
fi

repo=$(realpath -e "$1")
fixture="$root/verify/linux.sh"
other=$fixture
if (( $# == 2 )); then
    other=$(realpath -e "$2")
    [[ -f $other && -x $other && ! $other -ef $fixture ]] || { echo "Expected a separate candidate executable" >&2; exit 2; }
fi
cd "$root"
pin=$("$verify" suite pin)
if [[ $selection == probe ]]; then
    tests=("${case_arg[@]}")
else
    cases=$("$verify" suite "$selection" "${case_arg[@]}")
    read -r -a tests <<<"$cases"
fi
mkdir -p "$root/target"
run=$(mktemp -d "$root/target/pynfs.XXXXXXXX")
echo "Private run directory $run"
cd "$run"
if (( seeded == 4 )); then install -m700 "$root/verify/linux/suite-helper" reboot; fi

# Ignore changes in the checkout, including any pre-generated bindings.
export PYTHONNOUSERSITE=1 GIT_NO_REPLACE_OBJECTS=1
unset PYTHONPATH PYTHONHOME
git -C "$repo" archive --format=tar.gz --prefix=pynfs/ "$pin" >source.tar.gz
echo '3302708b5f49030f50236bd78436a07128d78eb510690349905e0ae85d4fad52  source.tar.gz' | sha256sum -c -
tar xzf source.tar.gz
python3 -V
for component in xdr rpc nfs4.1; do
    (cd "pynfs/$component" && python3 setup.py build) >"$component.build" 2>&1 || {
        tail -30 "$component.build" >&2
        exit 1
    }
done
(cd pynfs/nfs4.1 && python3 testserver.py --showcodesflags) >registry 2>registry.stderr
echo 'd0f1575d3148df3a70c88f7766b7233b175be7cdccb424f4d13f52af01e6e1f6  registry' | sha256sum -c -
"$verify" suite registry >reviewed-registry
cmp registry reviewed-registry

# The suite clears its tmp subtree. Only the two fixtures we launch get this path.
scratch=suite-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
cleanup() {
    if [[ -n ${pid:-} ]]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
        unset pid
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

capture() {
    local output=$run/$1 executable=$2 port rc=0
    # Ask the kernel for a free loopback port separately on each launch.
    # The fixture still has to bind successfully before the driver can run.
    port=$(python3 -I -c 'import socket
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])')
    local args=("127.0.0.1:$port/v000/$scratch" --minorversion="$minor" --uid=1000 --gid=1000 --showomit "${traffic[@]}" "${tests[@]}")
    mkdir "$output"
    echo "$pin" >"$output/revision"
    echo "${args[*]}" >"$output/argv"
    sha256sum "$executable" | cut -d' ' -f1 >"$output/fixture.sha256"
    local cmd=("$executable")
    if [[ $executable -ef $fixture ]]; then
        echo linux >"$output/role"
        cmd+=("$port")
    elif (( seeded >= 3 )); then
        echo candidate >"$output/role"
        cmd=("$fixture" "$port" "$executable")
    else
        echo candidate >"$output/role"
        mkdir -p "$output/vol/v000/$scratch/tmp"
        if (( seeded )); then
            mkdir -p "$output/vol/v000/$scratch/tree/dir"
            : >"$output/vol/v000/$scratch/tree/file"
            if (( seeded == 2 )); then
                ln -s file "$output/vol/v000/$scratch/tree/link"
            fi
        fi
        cmd+=(127.0.0.1 "$port" "$output/vol" 127.0.0.1)
    fi
    : >"$output/fixture.log"
    SUITE_DIR=$scratch SUITE_TREE=$seeded timeout -k 5 "$((driver_seconds + 120))" "${cmd[@]}" >"$output/fixture.log" 2>"$output/fixture.stderr" &
    pid=$!
    local ready_checks=450
    if ((seeded == 4)); then ready_checks=1200; fi
    for ((attempt=0; attempt<ready_checks; attempt++)); do
        if grep -qx READY "$output/fixture.log"; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if ! grep -qx READY "$output/fixture.log" || ! kill -0 "$pid"; then
        echo "Fixture failed to start. See $output/fixture.stderr" >&2
        exit 1
    fi
    local driver=testserver.py
    if [[ $selection == cross-fs-cases ]]; then
        # Keep the exact upstream parser rejection with the same fixture and arguments.
        local original=0
        cp "$output/argv" "$output/original.argv"
        (cd pynfs/nfs4.1 && timeout -k 5 20 python3 -u testserver.py "${args[@]}") \
            >"$output/original.log" 2>"$output/original.stderr" || original=$?
        echo "$original" >"$output/original.status"
        echo "$1 unmodified testserver.py exited $original"
        [[ $original == 2 && ! -s $output/original.log ]]
        grep -Fx 'testserver.py: error: Need to use absolute path for --usespecial' "$output/original.stderr"
        driver=testserver-lkpp4.py
        (
            cd pynfs/nfs4.1
            sed -e 's/if path\[0\]/path = os.fsencode(path)\n                if path[:1]/' \
                -e 's/if path\[-1\]/if path[-1:]/' testserver.py >"$driver"
            sha256sum testserver.py "$driver" server41tests/st_lookupp.py >"$output/cli.sha256"
            "$verify" suite cross-fs-sources | cmp "$output/cli.sha256" -
            diff -U0 --label testserver.py --label "$driver" testserver.py "$driver" \
                >"$output/cli.diff" || [[ $? == 1 ]]
        )
        echo "$1 adapted CLI only, unchanged LKPP4 test"
    fi
    local started ended
    read -r started _ </proc/uptime
    (cd pynfs/nfs4.1
     if (( seeded == 4 || seeded == 6 )); then
         # Bound each evidence stream even on a repeated retry.
         ulimit -Sf 65536
     fi
     if (( seeded == 4 )); then
         export SUITE_TIMEOUT=$pid SUITE_SIDE=$1
     fi
     timeout -k 5 "$driver_seconds" python3 -u "$driver" "${args[@]}" </dev/null) \
        >"$output/pynfs.log" 2>"$output/stderr" || rc=$?
    read -r ended _ </proc/uptime
    # Linux reports boot time in seconds with two fractional digits.
    echo "$((10#${ended/./} - 10#${started/./}))" >"$output/elapsed-centiseconds"
    echo "$rc" >"$output/status"
    if (( rc == 124 || rc == 137 )); then
        echo "$1 test driver timed out. Results incomplete. See $output/stderr" >&2
        exit 1
    fi
    kill -0 "$pid" || { echo "Fixture exited early" >&2; exit 1; }
    local witness='' observation=CLEAN
    if (( seeded == 3 )); then
        witness="nodev block char fifo socket"
    elif (( seeded == 5 && rc == 0 )); then
        observation=CREATED
        witness="symlink=777 fifo=755 socket=755"
    elif (( seeded == 4 )) && [[ -s $output/restarted ]]; then
        # A failed setup may never call the helper. A cleanup signal
        # before the last restart would itself trigger another restart.
        local stops=1
        if [[ ${case_arg[0]} == REBT3* ]]; then stops=2; fi
        if [[ $(grep -c '^OBSERVED STOPPED ' "$output/restarted") == "$stops" ]]; then
            witness=reboot
        fi
    fi
    if [[ -n $witness ]]; then
        # Signal the guest controller, not its GNU timeout supervisor.
        local children
        children=$(cat "/proc/$pid/task/$pid/children")
        [[ $children =~ ^([1-9][0-9]*)[[:space:]]*$ ]] || exit 1
        kill -USR1 "${BASH_REMATCH[1]}"
        for _ in {1..100}; do
            if grep -qx "OBSERVED $observation $scratch $witness" "$output/fixture.log"; then break; fi
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
    fi
    cleanup
    if [[ -d "$output/vol" ]]; then
        # Inspect the candidate tree after the server has stopped.
        local home="$output/vol/v000/$scratch/tmp"
        [[ -d $home && ! -L $home ]] || { echo "Missing candidate tmp" >&2; exit 1; }
        find "$home" -mindepth 1 -print -quit >"$output/residue"
        [[ ! -s $output/residue ]] || { echo "Candidate tmp was not cleaned" >&2; exit 1; }
        if (( seeded )); then
            local tree=$output/vol/v000/$scratch/tree
            [[ ! -L $tree && -d $tree/dir && ! -L $tree/dir && -f $tree/file && ! -L $tree/file && ! -s $tree/file ]] ||
                { echo "Candidate changed seeded objects" >&2; exit 1; }
            local exclude=()
            if (( seeded == 2 )); then
                if [[ ! -L $tree/link ]] || ! readlink -n "$tree/link" | cmp - <(printf file); then
                    echo "Candidate changed seeded symlink" >&2
                    exit 1
                fi
                exclude=('!' -path ./link)
            fi
            (cd "$tree" && find . -mindepth 1 ! -path ./dir ! -path ./file "${exclude[@]}" -print -quit) >>"$output/residue"
            [[ ! -s $output/residue ]] || { echo "Extra candidate tree entries" >&2; exit 1; }
        fi
    fi
    echo "$1 results"
    tail -2 "$output/pynfs.log"
}
capture linux "$fixture"
capture second "$other"
"$verify" suite "$comparison" "${case_arg[@]}" linux second
