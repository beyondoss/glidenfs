# Shared by the client scripts. Each script runs as root on the client with the
# export mounted on $MNT, and writes into $OUT:
#   verdicts        "PASS item" or "FAIL item: what"
#   ITEM.manifest   what must be the same on nfsd and on this server
# RESTART is the command that restarts the NFS server.
MNT=${MNT:-/mnt/t}
OUT=${OUT:?where the results go}
RESTART=${RESTART:?the command that restarts the server}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mkdir -p "$OUT"
: >"$OUT/verdicts"

pass() { echo "PASS $1" | tee -a "$OUT/verdicts"; }
fail() { echo "FAIL $1: $2" | tee -a "$OUT/verdicts"; }
# check ITEM COMMAND...: the command's success is the verdict; its last lines
# are the difference.
check() {
    local item=$1
    shift
    if "$@" >"$OUT/$item.log" 2>&1; then
        pass "$item"
    else
        fail "$item" "$(grep -v '^$' "$OUT/$item.log" | tail -4 | tr '\n' ' ' | cut -c1-400)"
        return 1
    fi
}
manifest() { python3 -I "$here/manifest.py" "$@"; }
restart_server() { $RESTART; }
# A fresh mount: nothing is read from what this client cached.
remount() {
    local i
    for i in $(seq 30); do umount $MNT 2>/dev/null && break; sleep 1; done
    ! mountpoint -q $MNT && mount -t ${MTYPE:-nfs4} -o "$OPTS" "$SPEC" $MNT
}
# The second client, as root.
other() { ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$CLIENT2" "$@"; }
record() { echo "RECORD $1: $2" | tee -a "$OUT/verdicts"; }
# as UID GID GROUPS COMMAND...: GROUPS is a comma list, or - for none.
as() {
    local uid=$1 gid=$2 groups=$3
    shift 3
    if [ "$groups" = - ]; then
        setpriv --reuid "$uid" --regid "$gid" --clear-groups env HOME=/var/tmp/home-"$uid" "$@"
    else
        setpriv --reuid "$uid" --regid "$gid" --groups "$groups" env HOME=/var/tmp/home-"$uid" "$@"
    fi
}
