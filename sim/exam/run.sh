#!/usr/bin/env bash
# The exam: put each bug back, one at a time, in a build of its own, and see whether random stories find it with no hint.
# `sim/exam/run.sh STORIES PATCH...` from anywhere. The tree is restored after each.
set -euo pipefail
sim=$(cd "$(dirname "$0")/.." && pwd)
stories=$1
shift
for patch in "$@"; do
    file=$(cd "$sim/.." && realpath "$patch")
    echo "== $(basename "$file" .patch)"
    (cd "$sim/.." && patch -p1 -s --no-backup-if-mismatch <"$file")
    trap '(cd "$sim/.." && patch -p1 -R -s --no-backup-if-mismatch <"$file")' EXIT
    "$sim/go.sh" sweep 1 "$stories" | head -12
    (cd "$sim/.." && patch -p1 -R -s --no-backup-if-mismatch <"$file")
    trap - EXIT
done
