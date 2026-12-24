#!/usr/bin/env bash
# From the workstation: rig.sh up | on server|client CMD... | down. Two c8id.2xlarge
# spot machines in one zone; the client one with nested virtualization. Launch
# code is read from gnfs-hegel-aws.sh so there is one copy.
set -uo pipefail
HERE=$HOME/.cache/tmp
. "$HERE/builder-pool/pool-lib.sh"
EV=${RIG:-$HERE/gnfs-v/thin/br-rig}; EVROOT=$EV; mkdir -p $EV
log() { echo "[${PFX:-br}] $*" >&2; }
die() { log "$*"; exit 1; }
eval "$(sed -n -e '/^SSHO=(/,/^rsshi()/p' -e '/^terminate() {/,/^}/p' -e '/^launch() {/,/^}/p' "$HERE/gnfs-hegel-aws.sh" | sed -e 's/--cpu-options NestedVirtualization=enabled/${NEST:-}/' -e 's/usw2-az1 usw2-az2 usw2-az3 usw2-az4/${AZS:-usw2-az2}/')"
one() {
  local side=$1
  [ -e $EV/$side ] && return 0
  IID="" IP="" TORE=0 NEST=""
  [ $side = client ] && NEST="--cpu-options NestedVirtualization=enabled"
  if [ $side = server ]; then TYPES="c8id.2xlarge m8id.2xlarge r8id.2xlarge m6id.2xlarge c6id.2xlarge"; else TYPES="r8id.2xlarge c8id.2xlarge m8id.2xlarge"; fi
  launch "$(cat $HERE/gnfs-record-aws.d/ami)" 60 "${PFX:-br}-$side"
  echo "IID=$IID IP=$IP TYPE=$TYPE PRICE=$PRICE AZ=$AZ" >$EV/$side
  aws ec2 create-tags --resources "$IID" --tags "Key=beyond-proof-expires,Value=$(($(date +%s) + 18000))" >/dev/null 2>&1
  rssh "sudo shutdown -h +290" >/dev/null 2>&1
  echo "PRIV=$(pq ec2 describe-instances --instance-ids $IID --query 'Reservations[0].Instances[0].PrivateIpAddress')" >>$EV/$side
  echo "$(date -u +%FT%TZ) UP $side $(tr '\n' ' ' <$EV/$side)" >>$EV/machines.log
}
case $1 in
up)
  # Both in one zone: the first zone that has room for both.
  for z in ${ZONES:-usw2-az1 usw2-az3 usw2-az4 usw2-az2}; do
    (AZS=$z; export AZS; eval "$(sed -n -e '/^launch() {/,/^}/p' "$HERE/gnfs-hegel-aws.sh" | sed -e 's/--cpu-options NestedVirtualization=enabled/${NEST:-}/' -e "s/usw2-az1 usw2-az2 usw2-az3 usw2-az4/$z/")"; one server) || continue
    (eval "$(sed -n -e '/^launch() {/,/^}/p' "$HERE/gnfs-hegel-aws.sh" | sed -e 's/--cpu-options NestedVirtualization=enabled/${NEST:-}/' -e "s/usw2-az1 usw2-az2 usw2-az3 usw2-az4/$z/")"; one client) && exit 0
    "$0" down
  done
  exit 1 ;;
on) side=$2; shift 2; . $EV/$side; ssh "${SSHO[@]}" admin@$IP "$@" ;;
down)
  for s in server client; do
    [ -e $EV/$s ] || continue; . $EV/$s
    aws ec2 terminate-instances --instance-ids $IID >/dev/null && aws ec2 wait instance-terminated --instance-ids $IID &&
      { echo "$(date -u +%FT%TZ) DOWN $s $IID" | tee -a $EV/machines.log; rm $EV/$s; }
  done ;;
esac
