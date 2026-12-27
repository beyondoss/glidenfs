#!/usr/bin/env bash
# The one command, from the workstation: table.sh
# Two spot machines (rig.sh, which waits for a slot), build and set up COMMIT,
# one trial of every side, its table, then up to N trials and M3, the table
# again, machines gone on every way out. A lost machine: both are replaced and
# the run goes on with what is missing. A tree difference stops everything.
# Output: $OUT/CLIENT-TABLE.md, raw logs in $OUT/logs.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd)
. "$here/table.conf"
export RIG=$OUT/rig PFX=ct
mkdir -p "$OUT/logs" "$RIG"
say() { echo "[table $(date -u +%H:%M:%S)] $*"; }
FINAL=$HOME/.cache/tmp/gnfs-v/final.md
# The scripts are this tree's; the product built is COMMIT's.
src=$OUT/src
rm -rf "$src"; mkdir -p "$src"
git -C "$repo" archive "$COMMIT" | tar -C "$src" -xf - || exit 1
rm -rf "$src/verify/client-speed"; cp -r "$here" "$src/verify/client-speed"
git -C "$src" init -q && git -C "$src" add -A || exit 1
R=$src/verify/client-speed/rig.sh
down() { case " $SIDES " in *" E "*) "$here/efs.sh" down ;; esac; "$R" down; }
trap down EXIT
trap 'exit 130' INT TERM HUP
table() { python3 -I "$here/table.py" "$OUT/logs" "$COMMIT" >"$OUT/CLIENT-TABLE.md"; say "table in $OUT/CLIENT-TABLE.md"; }
up() {
  "$R" up && "$src/verify/client-speed/setup.sh" "$VMLINUX" >>"$OUT/setup.log" 2>&1 &&
    "$R" on client 'sudo test -e /nvme/root.img' &&
    { [ -z "$M3_SIDES" ] || "$R" on client 'sudo test -x /root/cs/br_mount_m3'; } || { tail -15 "$OUT/setup.log"; return 1; }
  case " $SIDES " in *" E "*)
    "$here/efs.sh" up || return 1
    . "$RIG/efs"; "$R" on client "echo EFS_IP=$EFS_IP | sudo tee -a /root/br.env >/dev/null" ;;
  esac
}
# phase FROM TO SIDES LOADS
phase() {
  local rc
  while :; do
    "$src/verify/client-speed/drive.sh" "$1" "$2" "$OUT/logs" "$3" "$4"; rc=$?
    [ $rc = 0 ] && return 0
    if [ $rc = 1 ]; then
      echo "EI $(date -u +%H:%M)Z: TREE DIFFERENCE, measurement stopped: $(grep -ah '^DIFFER' "$OUT"/logs/result-*.tsv | head -3); logs $OUT/logs" >>"$FINAL"
      table; exit 1
    fi
    tries=$((tries + 1)); [ $tries -le 6 ] || { say "gave up after $tries machine pairs"; table; exit 1; }
    say "lost a machine (rc $rc): replacing both"
    "$R" down; rm -f "$RIG"/server "$RIG"/client
    until up; do tries=$((tries + 1)); [ $tries -le 6 ] || exit 1; "$R" down; sleep 60; done
  done
}
tries=0
until up; do tries=$((tries + 1)); [ $tries -le 2 ] || { say "no rig"; exit 1; }; "$R" down; sleep 60; done
say "rig up"
phase 1 1 "$SIDES" "$LOADS"; table
[ "$N" -lt 2 ] || { phase 2 "$N" "$SIDES" "$LOADS"; table; }
[ -z "$M3_SIDES" ] || { phase 1 "$M3_N" "$M3_SIDES" git,npm; table; }
say DONE
