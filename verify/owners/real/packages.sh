#!/usr/bin/env bash
# apt-get and dnf install packages that create their own user, into a root on
# the mount. The roots are the official debian and fedora images.
set -uo pipefail
. "$(dirname "$0")/lib.sh"

unpack() { # image dir
    local c
    [ -e /var/tmp/${1//:/-}.tar ] || { c=$(docker create "$1") && docker export "$c" -o /var/tmp/${1//:/-}.tar && docker rm "$c"; } || return 1
    mkdir "$2" && tar --numeric-owner -C "$2" -xpf /var/tmp/${1//:/-}.tar
}
enter() { # dir
    mount --bind /dev "$1/dev" && mount -t proc proc "$1/proc" && cp --remove-destination /etc/resolv.conf "$1/etc/resolv.conf"
}
leave() { umount "$1/proc" "$1/dev"; }
installed() { # dir command...
    local root=$1 rc
    shift
    enter "$root" || return 1
    chroot "$root" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive HOME=/root "$@"
    rc=$?
    leave "$root"
    return $rc
}
# Times and caches differ run to run: their entries are compared, not their bytes.
volatile='^(var/log|var/cache|var/lib/apt|var/lib/dnf|var/lib/rpm|usr/lib/sysimage|etc/shadow|etc/gshadow|etc/machine-id|var/lib/dpkg|var/lib/systemd|etc/pki/ca-trust/extracted|etc/ssl/certs/java)(/|$|-)|etc/ld\.so\.cache|\.pyc$|^etc/resolv\.conf|^etc/ssh/ssh_host_'
skip='^(dev|proc|sys)/|^var/cache/(apt|dnf|libdnf5)/|^var/lib/apt/lists/|^var/log/(dnf|hawkey)'

check debian-root unpack debian:trixie $MNT/deb
check apt-install installed $MNT/deb bash -c 'apt-get update -q && apt-get install -y -q --no-install-recommends redis-server openssh-server'
manifest $MNT/deb --no-content "$volatile" --skip "$skip" | sed -E "s/apt-dpkg-install-[A-Za-z0-9]{6}/apt-dpkg-install-X/g" >"$OUT/apt-install.manifest"
check apt-users installed $MNT/deb bash -c 'id redis && id sshd && test "$(stat -c %U /var/lib/redis)" = redis && dpkg --verify redis-server openssh-server'

check fedora-root unpack fedora:42 $MNT/fed
check dnf-install installed $MNT/fed bash -c 'dnf install -y -q --setopt=install_weak_deps=False nginx chrony'
manifest $MNT/fed --no-content "$volatile" --skip "$skip" >"$OUT/dnf-install.manifest"
check dnf-users installed $MNT/fed bash -c 'id nginx && id chrony && test "$(stat -c %U /var/lib/chrony)" = chrony && rpm -V nginx-core chrony'
