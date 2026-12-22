#!/usr/bin/env bash
# The kernels, proven. That the prover refuses each deliberate fault is
# crates/kernels/faults.sh.
set -uo pipefail
cd "$(dirname "$0")/../.."
verify() { CARGO_TARGET_DIR=${VERUS_TARGET:-/work/verus-target} RUSTFLAGS= RUSTUP_TOOLCHAIN=1.99.1 cargo verus verify --locked -p glidenfs-kernels "$@" 2>&1; }
out=$(verify) || { echo "FAIL verus"; grep -A12 '^error' <<<"$out" | head -60; exit 1; }
echo "PASS verus: $(grep -E 'verification results' <<<"$out" | tail -1)"
