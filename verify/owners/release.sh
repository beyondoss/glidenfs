#!/usr/bin/env bash
# The fixture's unconfined entry is compiled out of a release build. RELEASE is
# a glidenfs built without the `fixture` feature: each way of naming a volume
# by its path must be refused, and the server must not start.
#
#   bash verify/owners/release.sh RELEASE      (unprivileged; writes a temp dir)
set -uo pipefail
bin=$(realpath "${1:?RELEASE binary}")
dir=$(mktemp -d)
trap 'sh "$(dirname "$0")/ext4root.sh" -u "$dir"; rm -rf "$dir"' EXIT
sh "$(dirname "$0")/ext4root.sh" "$dir/root" || exit 1
mkdir -p "$dir/root/v000" "$dir/root/private"
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
failed=0
# A release server also insists on limits.
# A plain directory stands in for the delegated cgroup: nothing is started.
mkdir "$dir/cgroup"
touch "$dir/cgroup/cgroup.procs" "$dir/cgroup/cgroup.subtree_control"
limits=(--cgroup "$dir/cgroup" 536870912 1280)
check() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1: $(tail -3 "$dir/said")"; failed=1; fi; }
refused() { # args...: the server exits unclean and names the preparation program
    ! timeout 20 "$bin" "$@" </dev/null >"$dir/said" 2>&1 && grep -q 'glidenfs-prepare' "$dir/said" && ! grep -qx READY "$dir/said"
}
check command-line-root refused "${limits[@]}" --attested "$ip" 20490 "$dir/root" "$ip"
check command-line-root-with-recovery refused "${limits[@]}" --recovery --attested "$ip" 20490 "$dir/root" "$ip"
check launcher-command-line refused "${limits[@]}" --launcher 2 --attested "$ip" 20490 "$dir/root" "$ip"
# A launcher's ADD of a path, with the fixture's word and without.
for word in " direct" ""; do
    printf 'ADD %s 20490 %s %s%s\n' "$ip" "$dir/root" "$ip" "$word" |
        timeout 20 "$bin" "${limits[@]}" --launcher 2 --attested >"$dir/said" 2>&1
    check "add-a-path${word// /-}" grep -q "^REFUSED ADD $ip 20490 invalid" "$dir/said"
done
# An export process started by hand.
check export-process-by-hand refused --export-child 1 --attested "$ip" 20490 "$dir/root" "$ip"
[ $failed = 0 ] && echo "RELEASE: ALL PASS" || echo "RELEASE: FAILED"
exit $failed
