#!/usr/bin/env bash
# On the disposable AWS host (called by gnfs-hegel-aws.sh): build the properties test once, then run every property in its own process
# for each seed, `jobs` at a time, each with HEGEL_TEST_CASES cases and a wall-clock limit.
#   aws-run.sh <cases> <seeds,comma> <filter-regex|""> <jobs> <per-run-minutes>
# A property that finishes with exit 0 ran all <cases> cases (hegel stops at the first failure and shrinks it); 124 is the limit,
# any other status is a failure whose log holds the shrunk case and its reproduce_failure attribute.
set -uo pipefail
cases=$1 seeds=$2 filter=${3:-} jobs=$4 limit=$5
cd "$(dirname "$0")/../.."
OUT=$HOME/out
mkdir -p "$OUT"
echo "== $(uname -r) $(date -u +%FT%TZ) $(rustc --version) cases=$cases seeds=$seeds filter='$filter' jobs=$jobs limit=${limit}m"
cargo test --locked --release -p glidenfs --test properties --no-run --message-format json >"$OUT/build.json" 2>"$OUT/build.err" || { tail -n 30 "$OUT/build.err"; exit 1; }
bin=$(python3 -I - "$OUT/build.json" <<'PY'
import json, sys
exe = ""
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "properties" and m.get("executable"):
        exe = m["executable"]
print(exe)
PY
)
[ -x "$bin" ] || { echo "no properties binary"; exit 1; }
"$bin" --list --format terse 2>/dev/null | sed -n 's/: test$//p' | { if [ -n "$filter" ]; then command grep -E "$filter"; else cat; fi; } >"$OUT/tests.txt"
echo "tests: $(wc -l <"$OUT/tests.txt")"
: >"$OUT/results.txt"
run_one() {
  local test=$1 seed=$2 safe rc t0
  safe=${test//::/.}
  t0=$(date +%s)
  timeout --signal=KILL "${limit}m" env HEGEL_TEST_CASES="$cases" HEGEL_SEED="$seed" "$bin" --exact "$test" --nocapture >"$OUT/$safe.$seed.log" 2>&1
  rc=$?
  echo "$rc $test seed=$seed cases=$cases secs=$(($(date +%s) - t0))" >>"$OUT/results.txt"
}
export -f run_one
export bin OUT cases limit
for seed in ${seeds//,/ }; do
  while read -r t; do echo "$t $seed"; done <"$OUT/tests.txt"
done | xargs -P "$jobs" -L1 bash -c 'run_one "$0" "$1"'
{
  echo "property runs: $(wc -l <"$OUT/results.txt"), passed (exit 0): $(command grep -c '^0 ' "$OUT/results.txt"), timed out (137): $(command grep -c '^137 ' "$OUT/results.txt")"
  echo "failed:"
  command grep -v '^0 \|^137 ' "$OUT/results.txt" || echo "  none"
  echo "all:"
  sort -k2 "$OUT/results.txt"
} | tee "$OUT/summary.txt"
exit 0
