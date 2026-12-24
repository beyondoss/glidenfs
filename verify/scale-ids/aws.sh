#!/usr/bin/env bash
# PROTOTYPE: build the prototype and f89ab481, then measure as root on this throwaway machine.
# aws.sh SIZES ; verify/scale-ids/base.tar is `git archive f89ab481`, made before the upload.
set -e
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nfs-common fio bpftrace >/dev/null
build() { cargo build -q --release -p glidenfs && cargo build -q --release -p glidenfs-prepare; mkdir -p "$1"; cp "$CARGO_TARGET_DIR/release/glidenfs" "$CARGO_TARGET_DIR/release/glidenfs-prepare" "$1"; }
build /work/bin-head
mkdir -p /work/base && tar -C /work/base -xf verify/scale-ids/base.tar
(cd /work/base && build /work/bin-base)
sudo install -d -m755 /work/scale
rc=0
sudo timeout "$((5700 - $(cut -d. -f1 /proc/uptime)))" python3 -I -u verify/scale-ids/run.py /work/bin-head /work/bin-base "$1" || rc=$?
echo "run.py exit $rc"
sudo tar -C /work -czf verify/scale-ids/out.tgz scale
sudo chown "$(id -u)" verify/scale-ids/out.tgz
