#!/usr/bin/env bash
# What a fresh Debian 13 client needs. client-setup.sh real|second|xfstests (as root)
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nfs-common git python3 >/dev/null
if [ "$1" = second ]; then
    apt-get install -y -qq sqlite3 inotify-tools >/dev/null
elif [ "$1" = real ]; then
    apt-get install -y -qq docker.io docker-cli nodejs npm python3-psycopg >/dev/null || apt-get install -y -qq docker.io nodejs npm python3-psycopg >/dev/null
    apt-get install -y -qq sqlite3 inotify-tools python3-venv vim-nox cargo rustc build-essential docker-buildx >/dev/null
    for image in postgres:17 debian:trixie fedora:42 redis:8; do docker pull -q "$image"; done
else
    apt-get install -y -qq build-essential acl attr libacl1-dev libattr1-dev libaio-dev uuid-dev xfsprogs e2fsprogs fio bc dbench libcap-dev libgdbm-dev libssl-dev indent dump quota psmisc time xfslibs-dev liburing-dev libtool-bin autoconf automake libtirpc-dev libtool gawk >/dev/null
    cd /root
    [ -d xfstests-dev ] || git clone -q https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git
    cd xfstests-dev && git checkout -q 71641219a506ac62bfa231592394265ca812670e && make -j16 >/var/tmp/xfs-build.log 2>&1
    for u in fsgqa 123456-fsgqa; do id $u >/dev/null 2>&1 || useradd -m $u; done
    id fsgqa2 >/dev/null 2>&1 || useradd fsgqa2
fi
echo CLIENT-READY
