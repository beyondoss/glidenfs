#!/usr/bin/env bash
# The planted bugs of crates/client/faults against the first N (200) stories on a mount. For each bug, one of:
#   never-ran  no story reached the lines the patch changes
#   same       they ran, and what programs asked and were answered and what the disk holds at the end are as without the bug
#   changed    that differs, and no check complained
#   found      a check complained that does not without the bug
#   unknown    the changed lines have no count of their own (a constant, a type)
# sim/exam/client.sh SHARD OF. STUDY=1: only the half that may be looked at; HELD=1: only the other, of which only totals are told and
# kept. ONLY=regex: some of the studied half. FAULTS=dir: other patches, all studied. OUT=dir (sim/exam/out) keeps, for each studied bug,
# its sweep, its class and the trace of one story, beside the same story without the bug.
set -uo pipefail
cd "$(dirname "$0")/../.."
N=${N:-200}; OUT=$(realpath -m "${OUT:-sim/exam/out}"); FAULTS=${FAULTS:-}; CLEAN=$OUT/clean
judge="python3 -I sim/exam/judge.py"
target=$(realpath -m "${CARGO_TARGET_DIR:-sim/target}")
mkdir -p "$CLEAN"; secret=$(mktemp -d); trap 'sudo rm -rf "$secret"' EXIT
sweep() { SIM_SEEDS=$1 sim/go.sh mount sweep 1 "$N" > "$2" 2>&1; }

# Without a bug: the lines that run, in a build that counts them, then every story twice.
if [ ! -e "$CLEAN/b" ]; then
  tools=$(echo "$(rustc --print sysroot)"/lib/rustlib/*/bin)
  [ -x "$tools/llvm-cov" ] || rustup component add llvm-tools > /dev/null 2>&1
  prof=$(mktemp -d); chmod 755 "$prof"
  CARGO_TARGET_DIR=$target-cover RUSTFLAGS="-Cinstrument-coverage --cfg sim_cover" LLVM_PROFILE_FILE=$prof/build-%p.profraw SIM_COVER=$prof \
    sim/go.sh mount sweep 1 "$N" > "$CLEAN/cover.txt" 2>&1
  export tools prof target
  seq 1 "$N" | xargs -P "$(nproc)" -I{} sh -c '
    ls $prof/{}-*.profraw > /dev/null 2>&1 || exit 0
    $tools/llvm-profdata merge -sparse $prof/{}-*.profraw -o $prof/{}.profdata
    $tools/llvm-cov export -format=lcov -instr-profile=$prof/{}.profdata $target-cover/debug/libsim_client_node.so \
      -object $target-cover/debug/libsim_server_node.so crates/client/src crates/wire/src > $prof/{}.lcov'
  echo "lines counted in $(ls "$prof"/*.lcov 2>/dev/null | wc -l) of $N stories"
  $judge collect "$prof" "$CLEAN/cover.json"
  sudo rm -rf "$prof"
  sweep "$CLEAN/a" "$CLEAN/sweep.txt" || true
  sweep "$CLEAN/b" "$CLEAN/sweep-again.txt" || true
  [ "$(wc -l < "$CLEAN/a" 2>/dev/null)" = "$N" ] && [ "$(wc -l < "$CLEAN/b" 2>/dev/null)" = "$N" ] || { echo "the clean client does not play"; tail -20 "$CLEAN/sweep.txt"; rm -f "$CLEAN/b"; exit 1; }
fi
$judge noise "$CLEAN/a" "$CLEAN/b"

n=0; declare -A study held; traced=()
for p in ${FAULTS:-crates/client/faults}/*.patch; do
  n=$((n + 1)); [ $((n % $2)) = "$1" ] || continue
  b=$(basename "$p" .patch); half=$((0x$(echo -n "$b" | sha256sum | cut -c1-6) % 2))
  [ -n "$FAULTS" ] && half=0
  [ -n "${STUDY:-}" ] && [ "$half" = 1 ] && continue
  [ -n "${HELD:-}" ] && [ "$half" = 0 ] && continue
  [ -n "${ONLY:-}" ] && { [ "$half" = 1 ] || [[ ! $b =~ $ONLY ]]; } && continue
  if [ "$half" = 0 ]; then d=$OUT/$b; else d=$secret/bug; fi
  sudo rm -rf "$d"; mkdir -p "$d"
  if ! patch -p1 -s --no-backup-if-mismatch --dry-run < "$p" > /dev/null; then echo "a patch does not apply"; exit 1; fi
  patch -p1 -s --no-backup-if-mismatch < "$p" > /dev/null
  sweep "$d/seeds" "$d/sweep.txt" || true
  patch -p1 -R -s --no-backup-if-mismatch < "$p" > /dev/null
  if [ "$(wc -l < "$d/seeds" 2>/dev/null)" = "$N" ]; then
    $judge class "$p" "$CLEAN/cover.json" "$CLEAN/a" "$CLEAN/b" "$d/seeds" > "$d/class" 2> "$d/judge.err" || echo "broken	-" > "$d/class"
  else
    echo "does-not-build	-" > "$d/class"
  fi
  IFS=$'\t' read -r class seed rest < "$d/class"
  if [ "$half" = 0 ]; then
    study[$class]=$((${study[$class]:-0} + 1)); echo "STUDY $b	$(cat "$d/class")"
    if [ "$seed" != - ]; then
      patch -p1 -s --no-backup-if-mismatch < "$p" > /dev/null
      sim/go.sh mount play "$seed" > "$d/trace.txt" 2>&1
      patch -p1 -R -s --no-backup-if-mismatch < "$p" > /dev/null
      traced+=("$b $seed")
    fi
  else
    held[$class]=$((${held[$class]:-0} + 1)); sudo rm -rf "$d"
  fi
done
# The same stories without the bug, once the source is clean again.
for t in "${traced[@]}"; do
  read -r b seed <<< "$t"
  [ -e "$CLEAN/trace-$seed.txt" ] || sim/go.sh mount play "$seed" > "$CLEAN/trace-$seed.txt" 2>&1
  cp "$CLEAN/trace-$seed.txt" "$OUT/$b/clean-trace.txt"
done
echo -n "STUDY TOTALS:"; for c in never-ran same changed found unknown does-not-build broken; do echo -n " $c=${study[$c]:-0}"; done; echo
echo -n "HELD OUT TOTALS:"; for c in never-ran same changed found unknown does-not-build broken; do echo -n " $c=${held[$c]:-0}"; done; echo
