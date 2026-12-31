#!/usr/bin/env bash
# Build the server and the soak in release, then run it as root in a scope with
# a memory limit. Arguments are the soak's (--for, --seed, ...): see README.md.
#   verify/soak/run.sh --for 8h --seed 1
#   GNFS_SOAK_WORK=/big/disk/soak verify/soak/run.sh --for 10m
#   GNFS_SOAK_BINS=DIR verify/soak/run.sh ...   run binaries built before
#   verify/soak/run.sh status STATE_DIR         how a run is going
set -euo pipefail
if [[ ${1:-} == status ]]; then
    # Reads one file; safe at any time, and on a copy of the state folder.
    exec python3 -I "$(dirname "$0")/status.py" "${2:?run.sh status STATE_DIR}"
fi
cd "$(dirname "$0")/../.."
work=${GNFS_SOAK_WORK:-/var/tmp/gnfs-soak}
bins=${GNFS_SOAK_BINS:-}
mkdir -p "$work"
if [[ -z $bins ]]; then
    # Copies, so that a build made while a soak runs changes nothing under it.
    bins=$work/bin-$$
    mkdir -p "$bins"
    cargo build --locked --release -p glidenfs --features fixture --test soak \
        --message-format=json-render-diagnostics >"$bins/build.json"
    python3 -I - "$bins" <<'PY'
import json, shutil, sys
for line in open(sys.argv[1] + "/build.json"):
    said = json.loads(line)
    name = said.get("target", {}).get("name")
    if said.get("reason") == "compiler-artifact" and said.get("executable") and name in ("soak", "glidenfs"):
        shutil.copy(said["executable"], sys.argv[1] + "/" + name)
PY
    rm "$bins/build.json"
fi
[[ -x $bins/soak && -x $bins/glidenfs ]] || { echo "no binaries in $bins" >&2; exit 2; }

# The default load leaves 1 GB of a 4 GB machine free.
memory=3G
[[ " $* " == *" --load full "* ]] && memory=8G
scope=()
if command -v systemd-run >/dev/null && [[ -d /run/systemd/system ]]; then
    scope=(systemd-run --scope --quiet -p "MemoryMax=${GNFS_SOAK_MEMORY:-$memory}" -p MemorySwapMax=0
        -p CPUAccounting=yes -p IOAccounting=yes)
fi

# Whatever a harness that was itself killed left: only what is under the folder
# of this run, which carries its process id.
status=0
sudo -n "${scope[@]}" "$bins/soak" --work "$work/runs" --server "$bins/glidenfs" "$@" || status=$?
for at in $(awk -v under="$work/runs/" 'index($2, under) == 1 { print $2 }' /proc/mounts | sort -r); do
    echo "left mounted, unmounting: $at"
    sudo -n umount -l "$at" || true
done
# The server outlives a harness that was killed; its number is on file.
for file in "$work/runs"/*/ctl/server.pid; do
    [[ -f $file ]] || continue
    pid=$(<"$file")
    if [[ $(sudo -n readlink "/proc/$pid/exe" 2>/dev/null) == "$(realpath "$bins/glidenfs")" ]]; then
        sudo -n kill -KILL "$pid" || true
    fi
done
if [[ $status == 0 && -z ${GNFS_SOAK_BINS:-} ]]; then rm -rf "$bins"; fi
echo "exit $status; runs under $work/runs"
exit $status
