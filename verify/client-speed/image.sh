#!/usr/bin/env bash
# On the client machine, as root: the guest's root disk at /nvme/root.img, from
# this machine's /usr and /etc, the caches every load needs, and the binaries.
#   image.sh BIN_BR_MOUNT SERVER_KEY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=$1 key=$2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq git nodejs npm python3 e2fsprogs strace openssh-client nfs-common curl iptables iputils-ping >/dev/null
prep=/var/tmp/prep; mkdir -p $prep; cd $prep
if [ -z "${SLIM:-}" ]; then
[ -e express.git ] || git clone -q --bare https://github.com/expressjs/express.git express.git
[ -e rg.git ] || git clone -q --bare https://github.com/BurntSushi/ripgrep.git rg.git
if [ ! -e npm-ready ]; then
  rm -rf lock && git clone -q -b v5.1.0 express.git lock
  (cd lock && npm install --package-lock-only --no-audit --no-fund >/dev/null && npm ci --no-audit --no-fund --cache $prep/npmcache >/dev/null)
  cp lock/package-lock.json lock.json && touch npm-ready
fi
fi
[ -e tree.tar ] || tar -C /usr -cf tree.tar include lib/python3
[ -n "${SLIM:-}" ] || {
tc=$(dirname "$(dirname "$(su admin -c '~/.cargo/bin/rustup which cargo')")")
if [ ! -e cargo-ready ]; then
  rm -rf rgsrc && git clone -q -b 14.1.1 rg.git rgsrc
  (cd rgsrc && CARGO_HOME=$prep/cargo-home RUSTC=$tc/bin/rustc $tc/bin/cargo fetch -q) && touch cargo-ready
fi
}
root=/nvme/root; rm -rf $root; mkdir -p $root/{dev,proc,sys,tmp,run,var/tmp,srv/speed,mnt,root}
cp -a /usr /etc $root/
for l in bin sbin lib lib64; do ln -s usr/$l $root/$l; done
cp -a tree.tar $root/srv/
[ -n "${SLIM:-}" ] || { cp -a express.git rg.git npmcache cargo-home lock.json $root/srv/ && cp -a "$tc" $root/srv/toolchain; }
cp "$bin" $root/srv/br_mount
# The client built with counters (m3.py), and the mount that does nothing.
mkdir -p $root/srv/m3
[ ! -e "${bin}_m3" ] || cp "${bin}_m3" $root/srv/m3/br_mount
[ ! -e "${bin%/*}/br_null" ] || cp "${bin%/*}/br_null" $root/srv/br_null
install -m 600 "$key" $root/srv/key
cp $here/manifest.py $here/sqlite_load.py $here/meta.py $here/lat.py $here/during.py $here/hand.py $here/lost.py $root/srv/speed/
install -m 755 $here/guest.sh $root/init
printf '[safe]\n\tdirectory = *\n' >$root/etc/gitconfig
rm -f /nvme/root.img; truncate -s 24G /nvme/root.img
mkfs.ext4 -q -F -d $root /nvme/root.img
echo IMAGE-DONE
