#!/usr/bin/env bash
# PROTOTYPE: build, then run the isolation test as root on this throwaway machine.
set -e
command -v mount.nfs4 >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq nfs-common; } >/dev/null
command -v gcc >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq gcc libc6-dev; } >/dev/null
cargo build -q -p glidenfs --features fixture
cargo build -q -p glidenfs-prepare --features fixture
gcc -static -O2 -Wall -Wno-stringop-truncation -o "$CARGO_TARGET_DIR/debug/probe.bin" verify/shared-ids/probe.c
sudo install -d -m755 /work
sudo python3 -I verify/shared-ids/run.py "$CARGO_TARGET_DIR/debug"
