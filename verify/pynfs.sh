#!/usr/bin/env bash
# Run unmodified pynfs against two fresh, local, disposable fixtures.
set -euo pipefail
umask 077
selection=cases
comparison=compare
seeded=0
driver_seconds=180
traffic=()
if [[ ${1:-} == --tree ]]; then
    selection='tree-cases'
    comparison=compare-tree
    seeded=3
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
    echo "usage: bash verify/pynfs.sh [--baseline|--expanded|--extended|--tree|--lease|--callbacks|--binding] PYNFS_GIT_DIR [TRUSTED_CANDIDATE_BINARY] (unprivileged)" >&2
    exit 2
fi

repo=$(realpath -e "$1")
root=$(cd "$(dirname "$0")/.." && pwd)
fixture="$root/verify/linux.sh"
other=$fixture
if (( $# == 2 )); then
    other=$(realpath -e "$2")
    [[ -f $other && -x $other && ! $other -ef $fixture ]] || { echo "Expected a separate candidate executable" >&2; exit 2; }
fi
cd "$root"
cargo build --locked -p glidenfs-verify --target-dir "$root/target"
verify=$root/target/debug/glidenfs-verify
pin=$("$verify" suite pin)
cases=$("$verify" suite "$selection")
read -r -a tests <<<"$cases"
run=$(mktemp -d "$root/target/pynfs.XXXXXXXX")
echo "Private run directory $run"
cd "$run"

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
readarray -t ports < <(shuf -i 20000-59999 -n 2)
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
    local output=$run/$1 executable=$2 port=$3 rc=0
    local args=("127.0.0.1:$port/v000/$scratch" --minorversion=1 --uid=1000 --gid=1000 --showomit "${traffic[@]}" "${tests[@]}")
    mkdir "$output"
    echo "$pin" >"$output/revision"
    echo "${args[*]}" >"$output/argv"
    sha256sum "$executable" | cut -d' ' -f1 >"$output/fixture.sha256"
    local cmd=("$executable")
    if [[ $executable -ef $fixture ]]; then
        echo linux >"$output/role"
        cmd+=("$port")
    elif (( seeded == 3 )); then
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
    for _ in {1..450}; do
        if grep -qx READY "$output/fixture.log"; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if ! grep -qx READY "$output/fixture.log" || ! kill -0 "$pid"; then
        echo "Fixture failed to start. See $output/fixture.stderr" >&2
        exit 1
    fi
    local started ended
    read -r started _ </proc/uptime
    (cd pynfs/nfs4.1 && timeout -k 5 "$driver_seconds" python3 -u testserver.py "${args[@]}") \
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
    if (( seeded == 3 )); then
        # Signal the guest controller, not its GNU timeout supervisor.
        local children
        children=$(cat "/proc/$pid/task/$pid/children")
        [[ $children =~ ^([1-9][0-9]*)[[:space:]]*$ ]] || exit 1
        kill -USR1 "${BASH_REMATCH[1]}"
        for _ in {1..100}; do
            if grep -qx "OBSERVED CLEAN $scratch nodev block char fifo socket" "$output/fixture.log"; then break; fi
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
capture linux "$fixture" "${ports[0]}"
capture second "$other" "${ports[1]}"
"$verify" suite "$comparison" linux second
