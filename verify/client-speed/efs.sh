#!/usr/bin/env bash
# Side E: ONE temporary AWS EFS file system, elastic throughput, its one mount
# target in the server's subnet, with the pool's security group (it lets its own
# members reach each other: nothing new is made for that).
#   EFS_GO=yes efs.sh up | efs.sh down | efs.sh list
# up and down are safe to run again; down removes whatever carries the token.
#
# DO NOT RUN up UNTIL THE LEAD SAYS SO.
# Expected cost, us-west-2 (AWS price list, 2026-12-25): elastic reads $0.03/GB,
# writes $0.06/GB, Standard storage $0.30/GB-month. A trial of all loads writes
# about 3 GB and reads about 2 GB (estimate): $0.24. n=5 is about $1.20, storage
# for a few hours under $0.02. Under $3 even if every write is done twice.
set -euo pipefail
export AWS_DEFAULT_REGION=us-west-2 AWS_REGION=us-west-2
TOKEN=gnfs-ctable-efs
q() { aws "$@" --output text; }
fs_id() { q efs describe-file-systems --creation-token $TOKEN --query 'FileSystems[0].FileSystemId' | { grep -v '^None$' || true; }; }
targets() { q efs describe-mount-targets --file-system-id "$1" --query 'MountTargets[].MountTargetId'; }
case ${1:-} in
up)
  [ "${EFS_GO:-}" = yes ] || { echo "efs.sh: not allowed to create: the lead says when (EFS_GO=yes)" >&2; exit 2; }
  EV=${RIG:?the rig directory}
  . "$EV/server"
  read -r subnet sg < <(q ec2 describe-instances --instance-ids "$IID" --query 'Reservations[0].Instances[0].[SubnetId,SecurityGroups[0].GroupId]')
  fs=$(fs_id)
  [ -n "$fs" ] || fs=$(q efs create-file-system --creation-token $TOKEN --throughput-mode elastic --performance-mode generalPurpose \
    --no-backup --encrypted --tags Key=Name,Value=$TOKEN "Key=beyond-proof-expires,Value=$(($(date +%s) + 18000))" --query FileSystemId)
  until [ "$(q efs describe-file-systems --file-system-id "$fs" --query 'FileSystems[0].LifeCycleState')" = available ]; do sleep 5; done
  [ -n "$(targets "$fs")" ] || q efs create-mount-target --file-system-id "$fs" --subnet-id "$subnet" --security-groups "$sg" --query MountTargetId >/dev/null
  until [ "$(q efs describe-mount-targets --file-system-id "$fs" --query 'MountTargets[0].LifeCycleState')" = available ]; do sleep 10; done
  ip=$(q efs describe-mount-targets --file-system-id "$fs" --query 'MountTargets[0].IpAddress')
  echo "EFS_FS=$fs EFS_IP=$ip" >"$EV/efs"
  echo "$(date -u +%FT%TZ) UP efs $fs $ip" >>"$EV/machines.log" ;;
down)
  fs=$(fs_id)
  [ -n "$fs" ] || exit 0
  for mt in $(targets "$fs"); do aws efs delete-mount-target --mount-target-id "$mt"; done
  while [ -n "$(targets "$fs")" ]; do sleep 10; done
  aws efs delete-file-system --file-system-id "$fs"
  while [ -n "$(fs_id)" ]; do sleep 5; done
  echo "$(date -u +%FT%TZ) DOWN efs $fs" ;;
list) fs_id ;;
*) echo "usage: efs.sh up|down|list" >&2; exit 2 ;;
esac
