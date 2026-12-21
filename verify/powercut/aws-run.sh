#!/usr/bin/env bash
# On the disposable AWS host (called by gnfs-powercut-aws.sh): build GlideNFS, run the power-cut harness
# against it and, with --mutants, against each deliberate flush-ordering regression in mutants.py.
#   aws-run.sh [--variants N] [--jobs N] [--limit N] [--mutants [name,name]] [--only-mutants]
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH=$HOME/.cargo/bin:$PATH:/usr/sbin:/sbin
OUT=$HOME/out
VARIANTS=2 JOBS=24 LIMIT=0 MUT="" ONLYMUT=0 NOSERVER="" SEEDS="" OPS=150
while [ $# -gt 0 ]; do
  case "$1" in
    --variants) VARIANTS=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --limit) LIMIT=$2; shift 2 ;;
    --mutants) MUT=all; if [[ ${2:-} == [a-z]* ]]; then MUT=${2//,/ }; shift; fi; shift ;;
    --seeds) SEEDS=${2//,/ }; shift 2 ;;
    --ops) OPS=$2; shift 2 ;;
    --only-mutants) ONLYMUT=1; shift ;;
    --no-server) NOSERVER=--no-server; shift ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
PY="sudo -E env PATH=$PATH python3 -B verify/powercut/powercut.py"
export CARGO_TARGET_DIR=$HOME/tgt
BUILD=(cargo build --locked --release -p glidenfs --features fixture)
mkdir -p "$OUT/bin"
echo "== $(uname -r) $(date -u +%FT%TZ) rustc $(rustc --version)"
if [ "$ONLYMUT" = 0 ]; then
  "${BUILD[@]}" 2>&1 | tail -n 3
  cp "$CARGO_TARGET_DIR/release/glidenfs" "$OUT/bin/good"
  sha256sum "$OUT/bin/good"
  echo "== baseline: the unmodified server"
  rc=0
  $PY all --work /var/tmp/pc-good --server "$OUT/bin/good" --variants "$VARIANTS" --jobs "$JOBS" --limit "$LIMIT" --excl --port 24049 $NOSERVER 2>&1 | tee "$OUT/good.log" || rc=$?
  mkdir -p "$OUT/good" && cp /var/tmp/pc-good/{acks.json,acks2.json,results1.json,results2.json} "$OUT/good/" 2>/dev/null || true
  for f in log.img base.img; do zstd -q -T0 "/var/tmp/pc-good/$f" -o "$OUT/good/$f.zst" 2>/dev/null || true; done
  echo "baseline exit $rc"
else
  "${BUILD[@]}" >/dev/null 2>&1 || true
  cp "$CARGO_TARGET_DIR/release/glidenfs" "$OUT/bin/good" 2>/dev/null || true
fi
for sd in $SEEDS; do  # random workloads, filesystem-level cuts only
  echo "== random workload seed $sd, $OPS operations"
  rc=0
  $PY all --work "/var/tmp/pc-seed$sd" --server "$OUT/bin/good" --variants "$VARIANTS" --jobs "$JOBS" --no-server --no-chain --workload-seed "$sd" --ops "$OPS" --port $((25000 + sd % 50 * 10)) 2>&1 | tee "$OUT/seed-$sd.log" | grep -E "^(RED|[0-9]+ images|  +[0-9]+ )" | head -12 || rc=$?
  sudo rm -rf "/var/tmp/pc-seed$sd" || true
done
if [ -n "$MUT" ]; then
  [ "$MUT" != all ] || MUT=$(python3 verify/powercut/mutants.py list | cut -f1)
  n=0
  for m in $MUT; do
    n=$((n + 1))
    python3 verify/powercut/mutants.py apply "$m" . "$HOME/mut/$m"
    ( cd "$HOME/mut/$m" && RUSTFLAGS="--cap-lints allow" "${BUILD[@]}" 2>&1 | tail -n 2 ) 
    cp "$CARGO_TARGET_DIR/release/glidenfs" "$OUT/bin/$m"
  done
  echo "== mutants built: $MUT"
  pids=()
  n=0
  for m in $MUT; do
    n=$((n + 1))
    ( $PY all --work "/var/tmp/pc-$m" --server "$OUT/bin/$m" --variants 0 --jobs 8 --excl --max-red 4 --no-chain $(python3 verify/powercut/mutants.py list | awk -F'\t' -v m="$m" '$1==m{print $2}') --port $((26000 + n * 400)) >"$OUT/mutant-$m.log" 2>&1; echo "exit $?" >>"$OUT/mutant-$m.log" ) &
    pids+=($!)
    # three mutants at a time: each runs 8 grace-waiting jobs
    while [ "$(jobs -r | wc -l)" -ge 3 ]; do sleep 5; done
  done
  wait
  for m in $MUT; do echo "== mutant $m: $(python3 verify/powercut/mutants.py list | awk -F'\t' -v m="$m" '$1==m{print $3}')"; grep -E "^(RED|[0-9]+ images|exit|  +[0-9]+ )" "$OUT/mutant-$m.log" | head -12; done
fi
