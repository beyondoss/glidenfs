#!/usr/bin/env bash
# Server and client on this one machine, which is thrown away. SCRIPT must pass
# on the tree's own binaries and must fail on binaries built with
# faults/FAULT.patch (the server it starts as `run.sh red`).
#   GNFS_THROWAWAY=1 bash verify/owners/real/local.sh FAULT SCRIPT
# As a user with sudo, from anywhere. Both verdict files are printed.
set -euo pipefail
fault=${1:?fault} script=${2:?script}
[ "${GNFS_THROWAWAY:-}" = 1 ] || { echo "needs a machine that is thrown away (GNFS_THROWAWAY=1)"; exit 2; }
cd "$(dirname "$0")/../../.."
root=$PWD
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/target}
work=$CARGO_TARGET_DIR/real-local
# Built from a copy: the fault never touches the tree.
rm -rf "$work/tree" && mkdir -p "$work/tree"
tar -c --exclude=./target --exclude=./.git . | tar -x -C "$work/tree"
build() {
    (cd "$work/tree" && find . -name '*.rs' -exec touch {} + &&
        cargo build -q --locked --release -p glidenfs -p glidenfs-prepare)
    sudo mkdir -p "/opt/real/$1"
    sudo install -m755 "$CARGO_TARGET_DIR/release/glidenfs" "$CARGO_TARGET_DIR/release/glidenfs-prepare" "/opt/real/$1/"
}
build green
patch -d "$work/tree" -p1 -F0 --no-backup-if-mismatch -i "$root/verify/owners/real/faults/$fault.patch"
build red
# The server is this machine, reached as run.sh reaches any server.
sudo ip addr replace 10.99.0.1/32 dev lo
sudo bash -c 'mkdir -p /root/.ssh && { [ -e /root/.ssh/id_ed25519 ] || ssh-keygen -qt ed25519 -N "" -f /root/.ssh/id_ed25519; }
    cat /root/.ssh/id_ed25519.pub >>/root/.ssh/authorized_keys
    printf "SERVER=10.99.0.1\nCLIENT=10.99.0.1\nBINDIR=/opt/real/green\nREDDIR=/opt/real/red\n" >/root/real.env
    ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new 10.99.0.1 true'
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nfs-common python3 >/dev/null
# run.sh runs as root and names its scripts by their own path.
sudo rm -rf /opt/real/verify && sudo cp -r "$root/verify/owners" /opt/real/verify
run() { sudo bash /opt/real/verify/real/run.sh "$1" "$script"; }
verdicts() { sudo cat "/root/results/$1/$script/verdicts" 2>/dev/null || true; }
bad=0
run owners || bad=1
echo "--- clean verdicts"; verdicts owners
if run red; then
    echo "GREEN $fault: $script passed on the faulted server"
    bad=1
# Red is a finished run whose own checks failed, not a server or mount that
# never came up.
elif verdicts red | grep -q '^PASS' && verdicts red | grep -q '^FAIL'; then
    echo "RED  $fault: $script"
else
    echo "FAIL $fault: the faulted run did not reach its checks"
    bad=1
fi
echo "--- faulted verdicts"; verdicts red
exit $bad
