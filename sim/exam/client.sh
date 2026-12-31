#!/usr/bin/env bash
# As blind.sh, for the client: each planted bug of crates/client/faults against the first N stories on a mount. sim/exam/client.sh SHARD OF; STUDY=1 only the half that may be looked at, ONLY=regex some of it
set -uo pipefail
cd "$(dirname "$0")/../.."; mkdir -p out; N=${N:-200}; n=0; held=0; caught=0; broken=0; studied=0; found=0
for p in crates/client/faults/*.patch; do
  n=$((n + 1)); [ $((n % $2)) = "$1" ] || continue
  b=$(basename "$p" .patch); half=$((0x$(echo -n "$b" | sha256sum | cut -c1-6) % 2))
  [ -n "${STUDY:-}" ] && [ "$half" = 1 ] && continue
  [ -n "${ONLY:-}" ] && { [ "$half" = 1 ] || [[ ! $b =~ $ONLY ]]; } && continue
  if ! patch -p1 -s --no-backup-if-mismatch < "$p" > /dev/null; then echo "a patch does not apply"; exit 1; fi
  sim/go.sh mount sweep 1 "$N" > out/client.txt 2>&1
  hits=$(sed -nE 's/^([0-9]+) stories, ([0-9]+) broke a promise.*/\2/p' out/client.txt)
  if [ "$half" = 0 ]; then
    studied=$((studied + 1)); [ "${hits:-0}" -gt 0 ] && found=$((found + 1))
    echo "STUDY $b: ${hits:-does not build} $(grep -hoE '^  (disk|answered)/[a-z0-9-]+: [0-9]+|simos: .*|panicked at .*' out/client.txt | cut -c1-90 | sort | uniq -c | sort -rn | head -2 | paste -sd';')"
  else
    held=$((held + 1)); [ -z "$hits" ] && broken=$((broken + 1)); [ "${hits:-0}" -gt 0 ] && caught=$((caught + 1))
  fi
  patch -p1 -R -s --no-backup-if-mismatch < "$p" > /dev/null
done
echo "STUDY: $found found of $studied"
echo "HELD OUT: $caught found of $held, $broken do not build"
