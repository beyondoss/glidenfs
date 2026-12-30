#!/usr/bin/env bash
# Play random stories by seed on each old version: `sim/oldplay.sh SEED...`.
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p out
sim/go.sh script >/dev/null 2>&1
run=${CARGO_TARGET_DIR:-$PWD/sim/target}/debug/sim-run
for d in sim/.old/*-*; do
  n=$(basename $d); (cd $d/server-node && CARGO_TARGET_DIR=$PWD/target cargo build -q 2>build.log || tail -20 build.log)
  for s in "$@"; do sudo SIM_SERVER=$PWD/$d/server-node/target/debug/libsim_server_node.so $run play $s > out/p-$n-$s.txt 2>&1; echo "$n $s: $(grep -a ^fingerprint -A1 out/p-$n-$s.txt | tail -1 | cut -c1-200)"; done
done
