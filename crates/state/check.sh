#!/usr/bin/env bash
# R2: the state core and its dependencies build for a target with no std.
# For the push check. The second build is the negative control. Then R5.
set -uo pipefail
cd "$(dirname "$0")/../.."
target=x86_64-unknown-none
rustup target list --installed | grep -qx "$target" || rustup target add "$target" || exit 1
cargo check --locked -p glidenfs-state --target "$target" || { echo "FAIL state-core: needs std"; exit 1; }
out=$(cargo check --locked -p glidenfs-state --target "$target" --features probe_extern_std 2>&1) &&
    { echo "FAIL state-core: the std probe built"; exit 1; }
grep -q E0463 <<<"$out" || { echo "FAIL state-core: the std probe failed for another reason"; tail <<<"$out"; exit 1; }
echo "PASS state-core: no std"
bash crates/state/collections.sh && bash crates/state/collections.sh --self-test
