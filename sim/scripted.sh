#!/usr/bin/env bash
# Each story written from a fix: against today's server, and against one with the bug: put back, or the version that had it.
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p out
sum() { grep -E 'STORY|BREAKS|MARK' "$1" | cut -c1-260; }
echo "### today's code"; sim/go.sh seeds ${S:-300} $PWD/sim/stories/*.json > out/good.txt 2>&1; tail -3 sim/build.log; sum out/good.txt
for p in sim/exam/bugs/*.patch; do
  b=$(basename $p | cut -d- -f1); echo "### $b put back"; patch -p1 -s --no-backup-if-mismatch < $p
  sim/go.sh seeds ${S:-300} $PWD/sim/stories/$b-*.json > out/$b.txt 2>&1; sum out/$b.txt
  patch -p1 -R -s --no-backup-if-mismatch < $p
done
sim/go.sh script >/dev/null 2>&1
run=${CARGO_TARGET_DIR:-$PWD/sim/target}/debug/sim-run
for d in sim/.old/*-*; do
  n=$(basename $d); b=${n%-*}; echo "### the version of $n"
  (cd $d/server-node && CARGO_TARGET_DIR=$PWD/target cargo build -q 2>build.log || { grep -A12 -E '^error' build.log | head -40; })
  sudo SIM_SERVER=$PWD/$d/server-node/target/debug/libsim_server_node.so $run seeds ${S:-300} $PWD/sim/stories/$b-*.json > out/$n.txt 2>&1; sum out/$n.txt
done
echo "### today's code, random"; sim/go.sh sweep 1 ${N:-12000} | tee out/random.txt
