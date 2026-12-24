#!/usr/bin/env bash
# On the disposable AWS host (called by gnfs-powercut-aws.sh): build GlideNFS, run the power-cut harness
# against it and, with --mutants, against each deliberate durability regression in mutants.py.
#   aws-run.sh [--variants N] [--jobs N] [--limit N] [--seeds a,b] [--ops N] [--mutants [name,name]] [--only-mutants]
# Exit status is the gate: nonzero if the baseline or any seed is red or did not finish, if any mutant stays
# green (or crashed without a RED line), or if any job (a mutant build, a mutant run) did not run.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH=$HOME/.cargo/bin:$PATH:/usr/sbin:/sbin
OUT=$HOME/out
VARIANTS=2 JOBS=24 LIMIT=0 MUT="" ONLYMUT=0 NOSERVER="" SEEDS="" OPS=150 FAIL=0
OWNERS=0 CUTS=300 GROUPS=60
while [ $# -gt 0 ]; do
  case "$1" in
    --variants) VARIANTS=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --limit) LIMIT=$2; shift 2 ;;
    --mutants) MUT=all; if [[ ${2:-} == [a-z]* ]]; then MUT=${2//,/ }; shift; fi; shift ;;
    --seeds) SEEDS=${2//,/ }; shift 2 ;;
    --ops) OPS=$2; shift 2 ;;
    --only-mutants) ONLYMUT=1; shift ;;
    --owners) OWNERS=1; shift ;;
    --cuts) CUTS=$2; shift 2 ;;
    --groups) GROUPS=$2; shift 2 ;;
    --no-server) NOSERVER=--no-server; shift ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
PY="sudo -E env PATH=$PATH python3 -B verify/powercut/powercut.py"
export CARGO_TARGET_DIR=$HOME/tgt
BUILD=(cargo build --locked --release -p glidenfs --features fixture)
mkdir -p "$OUT/bin"
gate() { echo "GATE FAIL: $*"; FAIL=1; }
# a finished powercut run prints "N jobs: ..." and its per-path counts; no such line = it did not finish
finished() { command grep -q "^[0-9]* jobs: " "$1"; }
echo "== $(uname -r) $(date -u +%FT%TZ) rustc $(rustc --version)"
if [ "$OWNERS" = 1 ]; then  # power cuts under an owner (ownercut.py), served as a release serves
  cargo build --locked --release -p glidenfs -p glidenfs-prepare 2>&1 | tail -n 3
  sudo install "$CARGO_TARGET_DIR/release/glidenfs" "$CARGO_TARGET_DIR/release/glidenfs-prepare" /usr/local/bin/
  id glidenfs >/dev/null 2>&1 || sudo useradd -r -M glidenfs
  rc=0
  sudo -E env PATH=$PATH python3 -B verify/powercut/ownercut.py --work /var/lib/ownercut --out "$OUT/owners" \
    --server /usr/local/bin/glidenfs --confined /usr/local/bin/glidenfs-prepare --seeds "$(echo ${SEEDS:-1 2 3} | tr ' ' ,)" \
    --cuts "$CUTS" --groups "$GROUPS" --jobs "$JOBS" >"$OUT/owners.log" 2>&1 || rc=$?
  cat "$OUT/owners.log" | tail -n 40
  sudo chown -R "$(id -u)" "$OUT"
  exit "$rc"
fi
python3 -I verify/powercut/test_model.py >"$OUT/model-test.log" 2>&1 || gate "model unit tests"
tail -n 3 "$OUT/model-test.log"
if [ "$ONLYMUT" = 0 ]; then
  "${BUILD[@]}" 2>&1 | tail -n 3
  cp "$CARGO_TARGET_DIR/release/glidenfs" "$OUT/bin/good"
  sha256sum "$OUT/bin/good"
  echo "== baseline: the unmodified server"
  rc=0
  $PY all --work /var/tmp/pc-good --server "$OUT/bin/good" --variants "$VARIANTS" --jobs "$JOBS" --limit "$LIMIT" --excl --port 24049 $NOSERVER >"$OUT/good.log" 2>&1 || rc=$?
  cat "$OUT/good.log"
  mkdir -p "$OUT/good" && cp /var/tmp/pc-good/{acks.json,acks2.json,results1.json,results2.json} "$OUT/good/" 2>/dev/null || true
  for f in log.img base.img; do zstd -q -T0 "/var/tmp/pc-good/$f" -o "$OUT/good/$f.zst" 2>/dev/null || true; done
  echo "baseline exit $rc"
  { [ "$rc" = 0 ] && finished "$OUT/good.log"; } || gate "baseline exit $rc (red or did not finish)"
else
  "${BUILD[@]}" >/dev/null 2>&1 || true
  cp "$CARGO_TARGET_DIR/release/glidenfs" "$OUT/bin/good" 2>/dev/null || true
  [ -x "$OUT/bin/good" ] || gate "no baseline binary"
fi
for sd in $SEEDS; do  # random workloads: every cut restarts GlideNFS and reads over NFS (powercut.py prints the per-path counts)
  echo "== random workload seed $sd, $OPS operations"
  rc=0
  $PY all --work "/var/tmp/pc-seed$sd" --server "$OUT/bin/good" --variants "$VARIANTS" --jobs "$JOBS" --no-chain --workload-seed "$sd" --ops "$OPS" --port $((25000 + sd % 50 * 10)) >"$OUT/seed-$sd.log" 2>&1 || rc=$?
  command grep -E "^(RED|[0-9]+ images|[0-9]+ jobs|  +[0-9]+ )" "$OUT/seed-$sd.log" | head -12
  echo "seed $sd exit $rc"
  { [ "$rc" = 0 ] && finished "$OUT/seed-$sd.log"; } || gate "seed $sd exit $rc (red or did not finish)"
  sudo rm -rf "/var/tmp/pc-seed$sd" || true
done
if [ -n "$MUT" ]; then
  [ "$MUT" != all ] || MUT=$(python3 verify/powercut/mutants.py list | cut -f1)
  BUILT=""
  for m in $MUT; do
    if python3 verify/powercut/mutants.py apply "$m" . "$HOME/mut/$m" \
       && ( cd "$HOME/mut/$m" && RUSTFLAGS="--cap-lints allow" "${BUILD[@]}" 2>&1 | tail -n 2 ) \
       && cp "$CARGO_TARGET_DIR/release/glidenfs" "$OUT/bin/$m"; then
      BUILT="$BUILT $m"
    else
      gate "mutant $m did not build (skipped)"
    fi
  done
  echo "== mutants built:$BUILT"
  n=0
  for m in $BUILT; do
    n=$((n + 1))
    ( mrc=0
      $PY all --work "/var/tmp/pc-$m" --server "$OUT/bin/$m" --variants 0 --jobs 8 --excl --max-red 4 --no-chain $(python3 verify/powercut/mutants.py list | awk -F'\t' -v m="$m" '$1==m{print $2}') --port $((26000 + n * 400)) >"$OUT/mutant-$m.log" 2>&1 || mrc=$?
      echo "exit $mrc" >>"$OUT/mutant-$m.log" ) &
    # three mutants at a time: each runs 8 grace-waiting jobs
    while [ "$(jobs -r | wc -l)" -ge 3 ]; do sleep 5; done
  done
  wait
  RED=0 N=0
  for m in $MUT; do
    N=$((N + 1))
    echo "== mutant $m [$(python3 verify/powercut/mutants.py list | awk -F'\t' -v m="$m" '$1==m{print $4}')]: $(python3 verify/powercut/mutants.py list | awk -F'\t' -v m="$m" '$1==m{print $3}')"
    [ -f "$OUT/mutant-$m.log" ] || { gate "mutant $m never ran"; continue; }
    command grep -E "^(RED|[0-9]+ images|[0-9]+ jobs|exit|  +[0-9]+ )" "$OUT/mutant-$m.log" | head -12
    # red = the run exited 1 AND printed at least one RED image (a crash also exits 1: it is not red)
    if command grep -q "^RED " "$OUT/mutant-$m.log" && command grep -q "^exit 1$" "$OUT/mutant-$m.log" && finished "$OUT/mutant-$m.log"; then
      RED=$((RED + 1))
    else
      gate "mutant $m did not go red"
    fi
  done
  echo "mutants red: $RED of $N"
fi
if [ "$FAIL" = 0 ]; then echo "GATE GREEN"; else echo "GATE RED"; fi
exit "$FAIL"
