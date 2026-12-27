#!/usr/bin/env bash
# From the workstation: drive.sh FROM TO OUT [SIDES] [LOADS]
# One side at a time, each result pulled as soon as it is there (the machines
# are spot). A side already in OUT and complete is not run again. The order of
# the sides moves by one each trial. Stops at a tree difference or when the
# client machine cannot be reached.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); R=$here/rig.sh
from=$1 to=$2 out=$3 sides=${4:-"A B C D"} loads=${5:-git,npm,untar,cargo,sqlite,meta,seq,lost,hand}
mkdir -p "$out"
for t in $(seq "$from" "$to"); do
  order=$(echo $sides | awk -v t="$t" '{for(i=0;i<NF;i++) printf "%s ", $(((i+t-1)%NF)+1)}')
  for side in $order; do
    grep -aqs GUEST-DONE "$out/result-$t-$side.tsv" && continue
    "$R" on client "sudo bash /root/cs/run.sh $t $t $side $loads"; ran=$?
    "$R" on client "sudo sh -c 'cd /root/br && tar -cf - *-$t-$side.* server.log'" | tar -C "$out" -xf -
    grep -aq '^DIFFER' "$out/result-$t-$side.tsv" 2>/dev/null && { echo "DIFFER trial $t side $side"; exit 1; }
    [ $ran = 0 ] || { echo "LOST the client at trial $t side $side"; exit 3; }
    echo "pulled $t $side: $(grep -ac '^R' "$out/result-$t-$side.tsv") rows"
  done
done
echo DRIVE-DONE
