#!/usr/bin/env bash
# Each deliberate fault of real file owners (design section 4.7) must turn the
# two-user sweep red. A fault is a kernel feature (`kernel:NAME`) or a patch in
# faults/. Run as an ordinary user with sudo, on a machine that is thrown away.
# It edits the tree it runs in and puts it back.
#
#   bash verify/owners/faults.sh TARGET_DIR [FAULT...]
set -uo pipefail
target=${1:?TARGET_DIR}
shift
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
all=(kernel:squash_keeps_group_zero kernel:drop_window_group kernel:window_uid_accepted
    kernel:forced_loses kernel:approval_ignores_mode kernel:approval_ignores_groups
    kernel:switch_uid_first)
for f in "$here"/faults/*.patch; do all+=("$(basename "$f" .patch)"); done
[ $# -gt 0 ] && all=("$@")
failed=0
for fault in "${all[@]}"; do
    features=fixture,krb5i
    patch=
    # A fault in the preparation program or the startup scan shows in the gate.
    case "$fault" in gate_*) script=gate.sh ;; *) script=sweep.sh ;; esac
    case "$fault" in
    kernel:*) features+=,glidenfs-kernels/mut_${fault#kernel:} ;;
    *) patch=$here/faults/$fault.patch
        patch -p1 -F0 -s <"$patch" || { echo "BROKEN $fault: the patch does not apply"; failed=1; continue; } ;;
    esac
    if ! cargo build -q -p glidenfs --features "$features" >/tmp/fault.build 2>&1 ||
        ! cargo build -q -p glidenfs-prepare >>/tmp/fault.build 2>&1; then
        echo "BROKEN $fault: does not build"
        grep -a -A10 '^error' /tmp/fault.build | head -30
        failed=1
    elif sudo bash "$here/$script" "$target/debug" >/tmp/fault.out 2>&1; then
        echo "SURVIVED $fault"
        failed=1
    else
        echo "RED $fault: $(grep -a -m2 -E '^FAIL|stopping:|Error' /tmp/fault.out | tr '\n' ' ' | cut -c1-220)"
    fi
    [ -z "$patch" ] || patch -p1 -R -F0 -s <"$patch"
done
[ $failed = 0 ] && echo "FAULTS: ALL RED" || echo "FAULTS: FAILED"
exit $failed
