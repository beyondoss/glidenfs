#!/usr/bin/env bash
# The blind exam: each planted bug of the state code (crates/state/faults), kept for its ordinary tests, against the same N random stories.
# It is found if any story breaks a promise; today's code breaks none in them. Half of the bugs, by a hash of the name, may be studied.
# The other half is held out: its names are not printed, only how many were found.
#   sim/exam/blind.sh SHARD OF      STUDY=1: only the half that may be studied
set -uo pipefail
cd "$(dirname "$0")/../.."; mkdir -p out; N=${N:-1000}; n=0; held=0; caught=0; broken=0
for p in crates/state/faults/*.patch; do
  n=$((n + 1)); [ $((n % $2)) = "$1" ] || continue
  b=$(basename "$p" .patch); half=$((0x$(echo -n "$b" | sha256sum | cut -c1-6) % 2))
  [ -n "${STUDY:-}" ] && [ "$half" = 1 ] && continue
  if ! patch -p1 -s --no-backup-if-mismatch < "$p" > /dev/null; then echo "a patch does not apply"; git checkout -q crates 2>/dev/null; continue; fi
  sim/go.sh sweep 1 "$N" > out/blind.txt 2>&1
  told=$(grep -E '^[0-9]+ stories,' out/blind.txt); hits=$(echo "$told" | awk '{print $3}')
  if [ "$half" = 0 ]; then
    echo "STUDY $b: ${hits:-does not build} $(grep -E '^  [a-z]+/' out/blind.txt | cut -d: -f1,2 | tr -s ' ' | paste -sd';' | cut -c1-200)"
  else
    held=$((held + 1)); [ -z "$hits" ] && broken=$((broken + 1)); [ "${hits:-0}" -gt 0 ] && caught=$((caught + 1))
  fi
  patch -p1 -R -s --no-backup-if-mismatch < "$p" > /dev/null
done
echo "HELD OUT: $caught found of $held, $broken do not build"
