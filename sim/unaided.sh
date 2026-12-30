#!/usr/bin/env bash
# How often random stories find each known bug by themselves: every bug put back, or the version that had it, against N random stories.
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p out; N=${N:-3000}
say() { grep -E 'stories,|^  [a-z]+/|reached' "$1" | cut -c1-230; }
echo "### today"; sim/go.sh sweep 1 $N > out/u-today.txt 2>&1; say out/u-today.txt
for p in sim/exam/bugs/*.patch; do
  b=$(basename $p | cut -d- -f1); echo "### $b"; patch -p1 -s --no-backup-if-mismatch < $p
  sim/go.sh sweep 1 $N > out/u-$b.txt 2>&1; say out/u-$b.txt | grep -v reached
  patch -p1 -R -s --no-backup-if-mismatch < $p
done
sim/go.sh script >/dev/null 2>&1
run=${CARGO_TARGET_DIR:-$PWD/sim/target}/debug/sim-run
for d in sim/.old/*-bug; do
  n=$(basename $d); echo "### $n"
  (cd $d/server-node && CARGO_TARGET_DIR=$PWD/target cargo build -q 2>build.log || { grep -A12 -E '^error' build.log | head -40; })
  sudo SIM_SERVER=$PWD/$d/server-node/target/debug/libsim_server_node.so $run sweep 1 $N > out/u-$n.txt 2>&1; say out/u-$n.txt | grep -v reached
done
