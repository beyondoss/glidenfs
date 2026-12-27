#!/usr/bin/env bash
# Run the `mounted` test as PID 1 of a Firecracker guest, where git and npm
# then work on the mount. The guest's disk is this machine's /usr and /etc, so
# git, node and npm must be installed here; npm's packages are fetched here and
# installed there from the cache, as the guest has no network. Needs KVM, sudo.
#   mounted-guest.sh <vmlinux> <firecracker>
set -euo pipefail
kernel=$(realpath "$1") firecracker=$(realpath "$2")
repo=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$repo"
test=$(cargo test -p glidenfs --test mounted --no-run 2>&1 | tee /dev/stderr |
  sed -n 's/.*Executable tests\/mounted.rs (\(.*\))$/\1/p')
test=$(realpath "$test")
# The server's open helper: the guest has no toolchain to build it with.
cargo build -p glidenfs-prepare
target=$(dirname "$(dirname "$(dirname "$test")")")
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{dev,proc,sys,tmp,var/tmp,srv}
sudo cp -a /usr /etc "$root"/
for link in bin sbin lib lib64; do ln -s "usr/$link" "$root/$link"; done
# The test finds the server, and its own scratch, where they were built.
sudo mkdir -p "$root$target/tmp" "$root$(dirname "$test")"
sudo cp "$target/debug/glidenfs" "$target/debug/glidenfs-prepare" "$root$target/debug/"
sudo cp "$test" "$root$test"
sudo ln -s "$test" "$root/init"

# A repository with history to clone, and a small project to install.
srv=$work/srv
mkdir -p "$srv/repo" "$srv/app" "$srv/npmcache"
cp -r crates ARCHITECTURE.md "$srv/repo/"
git -C "$srv/repo" init -q
git -C "$srv/repo" -c user.name=t -c user.email=t@localhost add -A
git -C "$srv/repo" -c user.name=t -c user.email=t@localhost commit -qm one
printf 'two\n' >>"$srv/repo/ARCHITECTURE.md"
git -C "$srv/repo" -c user.name=t -c user.email=t@localhost commit -qam two
printf '{"name":"app","version":"1.0.0","dependencies":{"express":"4.21.2","typescript":"5.7.2"}}\n' \
  >"$srv/app/package.json"
(cd "$srv/app" && npm install --cache "$srv/npmcache" --no-audit --no-fund && rm -rf node_modules)
cat >"$srv/work.sh" <<'WORK'
# $1: a folder to make on the mount; $2: the same folder on the server's disk.
set -eu
export PATH=/usr/bin:/bin HOME=/tmp
rm -rf /tmp/npmcache && cp -r /srv/npmcache /tmp/npmcache
# The repository belongs to whoever made the image.
git config --global safe.directory '*'
mkdir "$1" && cd "$1"
git clone -q --no-local /srv/repo clone
git -C clone fsck --full
test -z "$(git -C clone status --porcelain)"
diff -r --exclude=.git /srv/repo clone
cp -r /srv/app app
(cd app && npm install --offline --cache /tmp/npmcache --no-audit --no-fund)
node -e 'require(process.cwd() + "/app/node_modules/express"); require(process.cwd() + "/app/node_modules/typescript")'
(cd app && node node_modules/typescript/bin/tsc --version)
sync .
diff -r --no-dereference . "$2"
echo "WORK $(find . | wc -l) names, as on the server"
WORK
sudo cp -a "$srv"/. "$root/srv/"

truncate -s 8G "$work/img"
sudo /usr/sbin/mkfs.ext4 -q -F -d "$root" "$work/img"
cat >"$work/vm.json" <<JSON
{"boot-source": {"kernel_image_path": "$kernel",
   "boot_args": "console=ttyS0 reboot=k panic=-1 pci=off root=/dev/vda rw init=/init quiet"},
 "drives": [{"drive_id": "root", "path_on_host": "$work/img", "is_root_device": true, "is_read_only": false}],
 "machine-config": {"vcpu_count": 4, "mem_size_mib": 4096}}
JSON
sudo timeout 2400 "$firecracker" --no-api --config-file "$work/vm.json" </dev/null | tee "$work/console"
grep -aq "GUEST EXIT 0" "$work/console"
