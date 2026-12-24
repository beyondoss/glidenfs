#!/usr/bin/env bash
# From the workstation: auto.sh VMLINUX drive-args...
# drive.sh, and when a spot machine is taken: start another, set it up and go on
# where drive.sh stopped. ZONES names the zone to replace a machine in.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
vmlinux=$1; shift
EV=$HOME/.cache/tmp/gnfs-v/thin/br-rig
export AWS_DEFAULT_REGION=us-west-2
gone() {
  local IID
  [ -e "$EV/$1" ] || return 0
  . "$EV/$1"
  [ "$(aws ec2 describe-instances --instance-ids "$IID" --query 'Reservations[0].Instances[0].State.Name' --output text)" != running ]
}
for _ in 1 2 3 4 5 6; do
  "$here/drive.sh" "$@" && exit 0
  rc=$?
  [ $rc = 3 ] || exit $rc
  sleep 90
  for m in server client; do gone $m && { echo "$(date -u +%T) replacing $m"; rm -f "$EV/$m"; }; done
  "$here/rig.sh" up && "$here/setup.sh" "$vmlinux" >"$EV/setup.log" 2>&1 || { echo "cannot replace: see $EV/setup.log"; exit 4; }
done
exit 5
