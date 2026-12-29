#!/usr/bin/env bash
# The fixture's unconfined entry is compiled out of a release build. RELEASE is
# a glidenfs built without the `fixture` feature: each way of naming a volume
# by its path must be refused.
#
#   sudo bash verify/owners/release.sh RELEASE      (root, throwaway machine)
set -uo pipefail
bin=$(realpath "${1:?RELEASE binary}")
[ "$(id -u)" = 0 ] || { echo "run as root on a throwaway machine"; exit 2; }
dir=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; sh "$(dirname "$0")/ext4root.sh" -u "$dir"; rm -rf "$dir"' EXIT
sh "$(dirname "$0")/ext4root.sh" "$dir/root" || exit 1
mkdir -p "$dir/root/v000" "$dir/root/private"
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
failed=0
ids=268435456
sock=$dir/control
check() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1: $(tail -3 "$dir/said")"; failed=1; fi; }
refused() { # args...: the server exits unclean and says what it takes
    ! timeout 20 "$bin" "$@" </dev/null >"$dir/said" 2>&1 && grep -q 'expected --control SOCKET --ids' "$dir/said" && ! grep -qx READY "$dir/said"
}
check command-line-root refused --attested "$ip" 20490 "$dir/root" "$ip"
check command-line-root-with-recovery refused --recovery --attested "$ip" 20490 "$dir/root" "$ip"
check control-socket-command-line-root refused --control "$sock" --ids "$ids" --attested "$ip" 20490 "$dir/root" "$ip"
check server-without-ids refused --control "$sock" --attested
# An ADD of a path, with the fixture's word and without.
bash "$(dirname "$0")/serve.sh" "$bin" "$sock" "$ids" --recovery --attested -- >"$dir/ready" 2>"$dir/said" &
server=$!
for _ in $(seq 100); do grep -qx READY "$dir/ready" && break; sleep 0.2; done
for word in " direct" ""; do
    python3 -I - "$sock" "ADD $ip 20490 $dir/root $ip$word" >"$dir/answer" <<'PY'
import socket, sys
control = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
control.settimeout(20)
control.connect(sys.argv[1])
control.send(sys.argv[2].encode())
print(control.recv(65536).decode())
PY
    check "add-a-path${word// /-}" grep -q "^REFUSED ADD $ip 20490 invalid" "$dir/answer"
done
[ $failed = 0 ] && echo "RELEASE: ALL PASS" || echo "RELEASE: FAILED"
exit $failed
