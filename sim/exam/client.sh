#!/usr/bin/env bash
# As blind.sh, for the client: each planted bug of crates/client/faults against the first N stories on a mount. sim/exam/client.sh SHARD OF
set -uo pipefail
cd "$(dirname "$0")/../.."; mkdir -p out; N=${N:-200}; n=0; held=0; caught=0; broken=0; studied=0; found=0
for p in crates/client/faults/*.patch; do
  n=$((n + 1)); [ $((n % $2)) = "$1" ] || continue
  b=$(basename "$p" .patch); half=$((0x$(echo -n "$b" | sha256sum | cut -c1-6) % 2))
  [ -n "${STUDY:-}" ] && [ "$half" = 1 ] && continue
  if ! patch -p1 -s --no-backup-if-mismatch < "$p" > /dev/null; then echo "a patch does not apply"; exit 1; fi
  sim/mounted.sh 0 "$N" > out/client.txt 2>&1
  hits=$(sed -n 's/^[0-9]* good, \([0-9]*\) bad$/\1/p' out/client.txt)
  if [ "$half" = 0 ]; then
    studied=$((studied + 1)); [ "${hits:-0}" -gt 0 ] && found=$((found + 1))
    echo "STUDY $b: ${hits:-does not build} $(grep -hoE 'BROKEN.*|HANG.*|simos: .*|panicked at .*|the client ended.*' out/client.txt | cut -c1-90 | sort | uniq -c | sort -rn | head -2 | paste -sd';')"
  else
    held=$((held + 1)); [ -z "$hits" ] && broken=$((broken + 1)); [ "${hits:-0}" -gt 0 ] && caught=$((caught + 1))
  fi
  patch -p1 -R -s --no-backup-if-mismatch < "$p" > /dev/null
done
echo "STUDY: $found found of $studied"
echo "HELD OUT: $caught found of $held, $broken do not build"
