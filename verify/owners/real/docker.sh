#!/usr/bin/env bash
# docker build with the context on the mount. Then Docker's data-root on the
# mount, only to record what happens (put back afterwards).
set -uo pipefail
. "$(dirname "$0")/lib.sh"
[ -d /var/tmp/express.git ] || git clone -q --bare https://github.com/expressjs/express.git /var/tmp/express.git || exit 1
src=/var/tmp/ctx-src
rm -rf $src && git clone -q /var/tmp/express.git $src && rm -rf $src/.git
printf 'FROM debian:trixie\nCOPY . /app\nRUN cd /app && find . -type f ! -name Dockerfile -print0 | sort -z | xargs -0 sha256sum >/sums\n' >$src/Dockerfile
(cd $src && find . -type f ! -name Dockerfile -print0 | sort -z | xargs -0 sha256sum) >/var/tmp/ctx.sums
docker save debian:trixie -o /var/tmp/debian-image.tar || exit 1
cp -a $src $MNT/ctx
build() {
    remount && DOCKER_BUILDKIT=1 docker build --no-cache -q -t ctx $MNT/ctx && docker run --rm ctx cat /sums >/var/tmp/image.sums &&
        diff /var/tmp/ctx.sums /var/tmp/image.sums | head -5 && cmp /var/tmp/ctx.sums /var/tmp/image.sums
}
check build-context-on-the-mount build

cp /etc/docker/daemon.json /var/tmp/daemon.json 2>/dev/null
restore() {
    systemctl stop docker docker.socket containerd
    rm -f /etc/docker/daemon.json
    [ -e /var/tmp/daemon.json ] && cp /var/tmp/daemon.json /etc/docker/daemon.json
    systemctl start containerd docker
}
trap restore EXIT
systemctl stop docker docker.socket containerd
mkdir -p $MNT/docker
printf '{"data-root": "%s/docker", "features": {"containerd-snapshotter": false}}\n' $MNT >/etc/docker/daemon.json
if ! timeout 120 systemctl start containerd docker; then
    record data-root "dockerd does not start"
else
    record data-root-driver "$(timeout 60 docker info -f '{{.Driver}}' 2>&1 | tail -1)"
    out=$(timeout 600 sh -c "docker load -q </var/tmp/debian-image.tar && docker run --rm debian:trixie sh -c 'useradd x && id x && echo ran'" 2>&1)
    record data-root-run "rc=$? $(tail -3 <<<"$out" | tr '\n' ' ' | cut -c1-300)"
fi
journalctl -u docker --since -15min --no-pager | grep -iE 'overlay|driver|error' | tail -15 >"$OUT/data-root.journal"
timeout 60 docker system prune -af >/dev/null 2>&1
exit 0
