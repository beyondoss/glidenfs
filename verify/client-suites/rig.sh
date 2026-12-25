#!/usr/bin/env bash
# rig.sh one NAME "TYPES" VOL [nest] | on NAME CMD... | down [NAME...] | priv NAME
set -uo pipefail
HERE=$HOME/.cache/tmp
. "$HERE/builder-pool/pool-lib.sh"
EV=$HERE/gnfs-v/eh/pairs; EVROOT=$HERE/gnfs-v/eh/logs
log() { echo "[eh] $*" >&2; }
die() { log "$*"; exit 1; }
eval "$(sed -n -e '/^SSHO=(/,/^rsshi()/p' -e '/^terminate() {/,/^}/p' -e '/^launch() {/,/^}/p' "$HERE/gnfs-hegel-aws.sh" | sed -e 's/--cpu-options NestedVirtualization=enabled/${NEST:-}/' -e 's/usw2-az1 usw2-az2 usw2-az3 usw2-az4/${AZS:-usw2-az2}/')"
case $1 in
one)
  side=$2; [ -e $EV/$side ] && { echo "exists"; exit 0; }
  IID="" IP="" TORE=0
  [ "${5:-}" = nest ] && NEST="--cpu-options NestedVirtualization=enabled"
  TYPES=$3 launch "$(cat $HERE/gnfs-record-aws.d/ami)" $4 "eh-$side"
  echo "IID=$IID IP=$IP TYPE=$TYPE PRICE=$PRICE AZ=$AZ" > $EV/$side
  aws ec2 create-tags --resources "$IID" --tags Key=gnfs-eh,Value=1 "Key=beyond-proof-expires,Value=$(($(date +%s) + 28800))" >/dev/null 2>&1
  rssh "sudo shutdown -h +${LIFE:-420}" >/dev/null 2>&1
  echo "PRIV=$(pq ec2 describe-instances --instance-ids $IID --query 'Reservations[0].Instances[0].PrivateIpAddress')" >> $EV/$side
  echo "$(date -u +%FT%TZ) UP $side $(tr '\n' ' ' < $EV/$side)" >> $EV/../logs/machines.log ;;
on) side=$2; shift 2; . $EV/$side; ssh "${SSHO[@]}" admin@$IP "$@" ;;
down)
  shift; [ $# -gt 0 ] || set -- $(ls $EV)
  for s in "$@"; do [ -e $EV/$s ] || continue; . $EV/$s; aws ec2 terminate-instances --instance-ids $IID >/dev/null && aws ec2 wait instance-terminated --instance-ids $IID && { echo "$(date -u +%FT%TZ) DOWN $s $IID" | tee -a $EV/../logs/machines.log; rm $EV/$s; }; done ;;
esac
