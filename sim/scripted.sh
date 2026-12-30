#!/usr/bin/env bash
# Each story written from a fix, with the bug put back and without it.
set -uo pipefail
cd "$(dirname "$0")/.."; mkdir -p tr2
F="crates/state/src/files/namespace.rs crates/state/src/holding/conflict.rs crates/state/src/holding/lock.rs crates/glidenfs/src/volume.rs"
rm -rf /tmp/ok; mkdir /tmp/ok; cp --parents $F /tmp/ok/
sum() { grep -E 'STORY|replays|^  (Asked|Answered|Lost|Sent|Killed|Started|Copied|Restored|Link)|@@|panick' "$1" | cut -c1-200; }
echo "### today's code"; sim/go.sh script $PWD/sim/stories/*.json > tr2/good.txt 2>&1; sum tr2/good.txt
for b in 4aa7c88b a5fc44e8; do
  echo "### $b put back"; patch -p1 -s --no-backup-if-mismatch < sim/exam/bugs/$b-*.patch; [ $b = 4aa7c88b ] && python3 sim/mark.py
  sim/go.sh script $PWD/sim/stories/$b-*.json > tr2/$b.txt 2>&1; sum tr2/$b.txt
  cp -r /tmp/ok/. .; touch $F
done
echo "### today's code, random"; sim/go.sh sweep 1 3000 | tee tr2/random.txt
