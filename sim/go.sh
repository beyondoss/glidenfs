#!/usr/bin/env bash
# Build the simulator and run it as root on this machine: `sim/go.sh sweep 1 200`.
set -euo pipefail
cd "$(dirname "$0")"
cargo build -q -p sim-server-node -p sim-client-node -p sim-world -p sim-run 2>build.log || { grep -A20 -E "^error" build.log | head -80; exit 1; }
# The client locks its memory.
mapfile -t sim < <(env | grep '^SIM_')
exec sudo env "${sim[@]}" sh -c 'ulimit -l unlimited; exec "$@"' sh "${CARGO_TARGET_DIR:-$PWD/target}/debug/sim-run" "$@"
