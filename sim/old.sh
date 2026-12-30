#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p out
sim/go.sh script >/dev/null 2>&1; grep -A9 ^error sim/build.log
run=${CARGO_TARGET_DIR:-$PWD/sim/target}/debug/sim-run
for n in ${V:-4804bc3a-bug ff4c355a-bug}; do
  d=sim/.old/$n; echo "### the version of $n"
  (cd $d/server-node && CARGO_TARGET_DIR=$PWD/target cargo build -q 2>build.log || { grep -A12 -E '^error' build.log | head -40; })
  sudo SIM_SERVER=$PWD/$d/server-node/target/debug/libsim_server_node.so $run seeds ${S:-500} $PWD/sim/stories/${n%-*}-*.json 2>&1 | cut -c1-260 | tee out/$n.txt
done
