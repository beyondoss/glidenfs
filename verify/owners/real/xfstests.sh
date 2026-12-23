#!/usr/bin/env bash
# xfstests over the mount, as root on the client (verify/owners/real/client-setup.sh
# built it). Results accumulate under OUT; a finished chunk is not run again.
#
#   xfstests.sh nfsd|owners HOST0 HOST1 owner|auto
set -uo pipefail
kind=${1:?} h0=${2:?} h1=${3:?} set=${4:?owner|auto}
here=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:?}
export XFSTESTS_DIR=${XFSTESTS_DIR:-/root/xfstests-dev}
mkdir -p "$OUT"
if [ "$set" = owner ]; then
    # Design 4.7's owner group, and two the real-client runs added (125, 694).
    list=$(printf 'generic/%s ' 087 088 123 125 126 128 193 314 317 355 378 597 598 694 696)
else
    # The group lists the build made; `check -n` needs a config first.
    list=$(cd "$XFSTESTS_DIR/tests" && awk '/( |\t)auto( |\t|$)/ {d=FILENAME; sub("/group.list", "", d); print d "/" $1}' generic/group.list nfs/group.list)
fi
i=0
for chunk in $(echo $list | xargs -n 40 | tr ' ' ,); do
    i=$((i + 1))
    d=$OUT/$set-$i
    [ -e "$d/done" ] && continue
    rm -rf "$d"
    OUT=$d bash "$here/fstests.sh" $kind "$h0" "$h1" xfstests:tests -- ${chunk//,/ }
    touch "$d/done"
done
# One verdict a test.
cat "$OUT"/$set-*/xfstests-tests.tsv | sort >"$OUT/$set.tsv"
echo "$set: $(cut -f2 "$OUT/$set.tsv" | sort | uniq -c | tr '\n' ' ')"
