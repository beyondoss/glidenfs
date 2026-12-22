#!/usr/bin/env bash
# The kernels, proven; and each deliberate fault in the ones listed below
# refused by the prover.
set -uo pipefail
cd "$(dirname "$0")/../.."
verify() { CARGO_TARGET_DIR=${VERUS_TARGET:-/work/verus-target} RUSTFLAGS= RUSTUP_TOOLCHAIN=1.99.1 cargo verus verify --locked -p glidenfs-kernels "$@" 2>&1; }
out=$(verify) || { echo "FAIL verus"; grep -A12 '^error' <<<"$out" | head -60; exit 1; }
echo "PASS verus: $(grep -E 'verification results' <<<"$out" | tail -1)"
bad=0
for m in identity_length_only identity_ignores_rest stateid_accepts_old range_one_past range_reads_conflict_never \
    squash_keeps_group_zero drop_window_group window_uid_accepted forced_loses approval_ignores_mode \
    approval_ignores_groups switch_uid_first record_after_failure switch_keeps_old_record \
    thread_trusts_record port_boundary claims_overlap; do
    out=$(verify --features "mut_$m")
    if [ $? -ne 0 ] && grep -qE 'verification results::.* [1-9][0-9]* errors' <<<"$out"; then
        echo "RED  $m: $(grep -E 'verification results' <<<"$out" | tail -1)"
    else
        echo "GREEN $m"; bad=1; grep -E '^error' <<<"$out" | head -5
    fi
done
exit $bad
