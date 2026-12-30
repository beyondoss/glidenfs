#!/usr/bin/env bash
# The real client under programs, killed while one writes: sim/mounted.sh FROM TO, one story a seed. Seed 0 kills nobody.
set -uo pipefail
cd "$(dirname "$0")"
cargo build -q -p sim-server-node -p sim-client-node -p sim-world 2>build.log || { grep -A20 -E "^error" build.log | head -90; exit 1; }
export AT=${CARGO_TARGET_DIR:-$PWD/target}/debug OUT; OUT=$(mktemp -d)
one() {
  dir=$(sudo mktemp -d /var/tmp/sim-mounted-XXXXXX)
  sudo bash -c "cd $dir && ulimit -l unlimited && timeout 60 env -i TMPDIR=. RUST_BACKTRACE=0 $AT/sim-world $AT/libsim_server_node.so $AT/libsim_client_node.so $1" > "$OUT/$1" 2>&1 < /dev/null && mv "$OUT/$1" "$OUT/$1.good"
  sudo rm -rf "$dir"
}
export -f one
seq "$1" "$2" | xargs -P "$(nproc)" -I{} bash -c 'one {}'
bad=$(find "$OUT" -type f ! -name '*.good' | wc -l); good=$(find "$OUT" -name '*.good' | wc -l)
find "$OUT" -type f ! -name '*.good' | sort -V | head -"${SHOW:-5}" | while read -r f; do echo "seed $(basename "$f"):"; tail -"${LINES_KEPT:-12}" "$f" | cut -c1-400; done
echo "$good good, $bad bad"
cat "$OUT"/*.good 2>/dev/null | grep -h REACHED | sort | uniq -c
rm -rf "$OUT"
[ "$bad" = 0 ]
