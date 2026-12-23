#!/usr/bin/env bash
# Real-client filesystem suites over an NFSv4.1 mount: xfstests (fstests) and Connectathon (cthon04).
# Run as a sudo-capable user ON THE CLIENT; the server (GlideNFS or Linux nfsd) is already up with two exports.
#
#   verify/fstests.sh KIND HOST0 HOST1 SUITE... [-- extra check args]
#
# KIND   owners | nfsd. glide: two exports on two IPs (HOST0, HOST1), both port 2049, path /v000.
#        nfsd: /data/n0 on HOST0 and /data/n1 on HOST1. Both kinds mount with identical client options.
# SUITE  xfstests:GROUP  (quick, auto, ...; "xfstests:tests" runs only the test names after --)   or   cthon:basic|general|special|lock   (or cthon = all four)
# env    XFSTESTS_DIR (default ~/xfstests-dev), CTHON_DIR (~/cthon04), OUT (~/results/KIND), MOUNT_OPTS.
# Output $OUT/<suite>.log plus, for xfstests, $OUT/xfstests-GROUP.tsv ("test<TAB>pass|fail|notrun"). Run
# verify/fstests-diff.py to compare two kinds. One run per fresh server (the scratch export is wiped by xfstests).
set -uo pipefail
kind=${1:?kind}; h0=${2:?host0}; h1=${3:?host1}; shift 3
XFSTESTS_DIR=${XFSTESTS_DIR:-$HOME/xfstests-dev}; CTHON_DIR=${CTHON_DIR:-$HOME/cthon04}
OUT=${OUT:-$HOME/results/$kind}; mkdir -p "$OUT"
MOUNT_OPTS=${MOUNT_OPTS:-vers=4.1,proto=tcp,hard}
case $kind in owners) p0=/v000 p1=/v000 ;; nfsd) p0=/data/real/e1/v000 p1=/data/real/e2/v000 ;; *) echo "kind: owners|nfsd" >&2; exit 2 ;; esac
suites=(); while [[ $# -gt 0 && $1 != -- ]]; do suites+=("$1"); shift; done; [[ ${1:-} == -- ]] && shift
extra=("$@")

umount_all() { sudo umount -fl /mnt/test /mnt/scratch /mnt/cthon 2>/dev/null; true; }
trap umount_all EXIT

for s in "${suites[@]}"; do
  case $s in
  xfstests:*)
    g=${s#xfstests:}
    sudo mkdir -p /mnt/test /mnt/scratch; umount_all
    cat >"$XFSTESTS_DIR/local.config" <<CFG
export FSTYP=nfs
export TEST_DEV=$h0:$p0
export TEST_DIR=/mnt/test
export SCRATCH_DEV=$h1:$p1
export SCRATCH_MNT=/mnt/scratch
export NFS_MOUNT_OPTIONS="-o $MOUNT_OPTS"
export TEST_FS_MOUNT_OPTS="-o $MOUNT_OPTS"
CFG
    sel=(-g "$g"); [[ $g == tests ]] && sel=()
    (cd "$XFSTESTS_DIR" && sudo env LC_ALL=C ./check -nfs "${sel[@]}" "${extra[@]}") >"$OUT/xfstests-$g.log" 2>&1
    echo "xfstests $g exit $?" | tee -a "$OUT/xfstests-$g.log" | tail -1
    # per-test verdicts from check.log: "Passed all N tests" lines are not enough, parse the result files
    python3 -I - "$XFSTESTS_DIR/results" "$OUT/xfstests-$g.tsv" <<'PY'
import os, sys, re
root, out = sys.argv[1:]
rows = {}
for d, _, fs in os.walk(root):
    for f in fs:
        if f.endswith(".out.bad"):
            rows[os.path.relpath(os.path.join(d, f[:-8]), root)] = "fail"
        elif f.endswith(".notrun"):
            rows[os.path.relpath(os.path.join(d, f[:-7]), root)] = "notrun"
        elif f.endswith(".full") and not os.path.exists(os.path.join(d, f[:-5] + ".out.bad")):
            rows.setdefault(os.path.relpath(os.path.join(d, f[:-5]), root), "pass")
with open(out, "w") as o:
    for k in sorted(rows): o.write(f"{k}\t{rows[k]}\n")
PY
    mkdir -p "$OUT/xfstests-$g.results" && sudo cp -a "$XFSTESTS_DIR/results/." "$OUT/xfstests-$g.results/" 2>/dev/null
    sudo rm -rf "$XFSTESTS_DIR/results"
    ;;
  cthon|cthon:*)
    sudo mkdir -p /mnt/cthon; umount_all
    sudo mount -t nfs4 -o "$MOUNT_OPTS" "$h0:$p0" /mnt/cthon && sudo chmod 777 /mnt/cthon || exit 1
    list=${s#cthon}; list=${list#:}; [[ -z $list ]] && list="basic general special lock"
    for t in $list; do
      flag=-b; case $t in basic) flag=-b ;; general) flag=-g ;; special) flag=-s ;; lock) flag=-l ;; esac
      d=/mnt/cthon/ct-$t; sudo rm -rf "$d"
      (cd "$CTHON_DIR" && timeout 1800 sudo ./runtests $flag -f "$d") >"$OUT/cthon-$t.log" 2>&1
      rc=$?; echo "cthon $t exit $rc" | tee -a "$OUT/cthon-$t.log" | tail -1
    done
    ;;
  *) echo "unknown suite $s" >&2; exit 2 ;;
  esac
done
