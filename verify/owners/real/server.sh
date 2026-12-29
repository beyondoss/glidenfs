#!/usr/bin/env bash
# The server side of the real-client tests. Root only, on a machine that is
# thrown away: it formats nothing but wipes /data/real.
#
#   server.sh start nfsd|owners BINDIR CLIENT_IP[,IP...] IP [IP2]    nfsd ignores BINDIR
#   server.sh restart | stop
#
# Both servers keep their files under /data/real, on the same disk and kernel.
# nfsd: rw,sync,no_root_squash. owners: two volumes with real file owners.
# Two exports because xfstests needs a test and a scratch one; the second is
# served on IP2.
set -uo pipefail
data=/data/real
state=/run/real-server

stop() {
    exportfs -ua 2>/dev/null
    systemctl stop nfs-server 2>/dev/null
    pkill -x glidenfs 2>/dev/null
    for _ in $(seq 100); do pgrep -x glidenfs >/dev/null || break; sleep 0.2; done
}

start_owners() { # BINDIR CLIENT_IP IP [IP2]
    local bin=$1 client=$2 n=1 ip volumes=()
    shift 2
    for ip in "$@"; do
        local root=$data/e$n
        sh "$(dirname "$0")/../ext4root.sh" $root 4G || return 1
        mkdir -p $root/v000 $root/private
        chmod 700 $root $root/private
        chmod 755 $root/v000
        head -c 32 /dev/urandom >$root/private/.glidenfs-key
        printf GNFSNEW1 >$root/private/.glidenfs-epoch
        chmod 600 $root/private/.glidenfs-key $root/private/.glidenfs-epoch
        chown -R 4294967294:4294967294 $root/private
        volumes+=("$ip 2049 $root $client")
        n=$((n + 1))
    done
    # What a restart serves again.
    declare -p bin volumes >$state.volumes
    serve_owners
}

serve_owners() {
    local bin volumes
    . $state.volumes
    # Or the last run's READY is read before this one's server has written.
    rm -f /var/tmp/glide.out
    nohup bash "$(dirname "$0")/../serve.sh" "$bin/glidenfs" /run/gnfs-real.sock 268435456 --recovery --attested -- "${volumes[@]}" \
        </dev/null >/var/tmp/glide.out 2>>/var/tmp/glide.err &
    for _ in $(seq 100); do grep -qx READY /var/tmp/glide.out && return 0; sleep 0.2; done
    cat /var/tmp/glide.err
    return 1
}

start_nfsd() { # CLIENT_IP
    local n client
    : >/etc/exports
    # Take a client's groups from its request, as EFS and this server do, not
    # from the server's /etc/group (Debian's default).
    mkdir -p /etc/nfs.conf.d
    printf '[mountd]\nmanage-gids=n\n' >/etc/nfs.conf.d/real.conf
    systemctl restart nfs-mountd 2>/dev/null
    for n in 1 2; do
        mkdir -p $data/e$n/v000
        chmod 755 $data/e$n/v000
        for client in ${1//,/ }; do
            echo "$data/e$n/v000 $client(rw,sync,no_root_squash,no_subtree_check,fsid=$((100 + n)))" >>/etc/exports
        done
    done
    systemctl start nfs-server && exportfs -ra
}

case ${1:?command} in
start)
    kind=${2:?nfsd|owners}
    stop
    sh "$(dirname "$0")/../ext4root.sh" -u $data
    rm -rf $data /var/lib/glidenfs /var/tmp/glide.err
    mkdir -p $data
    chmod 755 /data $data
    echo "$kind" >$state
    case $kind in
    nfsd) start_nfsd "$4" ;;
    owners) start_owners "$3" "${@:4}" ;;
    esac
    ;;
restart)
    # nfsd: the service. owners: the server dies as in a crash, and a new one is
    # given the volumes again.
    case $(cat $state) in
    nfsd) systemctl restart nfs-server ;;
    owners)
        pkill -9 -x glidenfs
        for _ in $(seq 100); do pgrep -x glidenfs >/dev/null || break; sleep 0.2; done
        serve_owners
        ;;
    esac
    ;;
stop) stop ;;
esac
