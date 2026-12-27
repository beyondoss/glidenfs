#!/usr/bin/env bash
# One private MIT realm for a trusted local RPCSEC_GSS test command.
set +x
set -euo pipefail
# Before the umask below, which tests rely on for their private trees: mount
# tests walk this one as other ids, and a first cargo build would close it.
mkdir -p "${CARGO_TARGET_DIR:-target}/tmp"
umask 077
if (( $# == 0 || EUID == 0 )); then
    echo 'usage: bash verify/kerberos.sh COMMAND [ARGS ...] (unprivileged)' >&2
    exit 2
fi
realm=GLIDENFS.TEST
dir=$(mktemp -d /dev/shm/glidenfs-kerberos.XXXXXXXX)
# shellcheck disable=SC2329 # Invoked by the EXIT trap.
cleanup() {
    for pid in "${test_pid:-}" "${kdc_pid:-}"; do
        if [[ -n $pid ]]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT HUP

export KRB5_CONFIG=$dir/krb5.conf KRB5_KDC_PROFILE=$dir/kdc.conf
export KRB5_KTNAME=FILE:$dir/nfs.keytab KRB5_CLIENT_KTNAME=FILE:$dir/unused
export KRB5CCNAME=FILE:$dir/alice.ccache GLIDENFS_BOB_CCACHE=FILE:$dir/bob.ccache
export KRB5RCACHEDIR=$dir
unset KRB5_TRACE KRB5RCACHETYPE KRB5RCACHENAME GSS_USE_PROXY

port=$(python3 -I - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)
(( port >= 1024 ))
cat >"$KRB5_CONFIG" <<EOF
[libdefaults]
    default_realm = $realm
    dns_lookup_kdc = false
    dns_lookup_realm = false
    dns_canonicalize_hostname = false
    forwardable = true
    rdns = false
    udp_preference_limit = 1
    default_rcache_name = file2:$dir/replay
[realms]
    $realm = {
        kdc = 127.0.0.1:$port
    }
EOF
cat >"$KRB5_KDC_PROFILE" <<EOF
[kdcdefaults]
    kdc_listen = ""
    kdc_tcp_listen = 127.0.0.1:$port
[realms]
    $realm = {
        database_name = $dir/principal
        key_stash_file = $dir/stash
        acl_file = $dir/kadm5.acl
        max_life = 1h
        default_principal_flags = +preauth
    }
[logging]
    kdc = STDERR
EOF
if [[ -n ${GLIDENFS_KDB_DIR:-} ]]; then
    printf '[dbmodules]\n    db_module_dir = %s\n' "$GLIDENFS_KDB_DIR" >>"$KRB5_KDC_PROFILE"
fi

# Keep the temporary master password out of argv, environment and terminal.
master=$(od -An -N32 -tx1 -v /dev/urandom | tr -d ' \n')
printf '%s\n%s\n' "$master" "$master" | setsid -w kdb5_util create -s >/dev/null
unset master
for name in alice bob nfs/localhost; do
    kadmin.local addprinc -randkey "$name@$realm" >/dev/null
    kadmin.local ktadd -k "$dir/${name%%/*}.keytab" -norandkey "$name@$realm" >/dev/null
done
if [[ $1 == --mount || $1 == --restart-mount || $1 == --persistent-restart ]]; then
    case $1 in
        --mount) [[ $# == 2 && -x $2 ]] || exit 2 ;;
        --restart-mount) [[ $# == 3 && -x $2 && -x $3 ]] || exit 2 ;;
        --persistent-restart) [[ $# == 1 && -x ${CANDIDATE:-} ]] || exit 2 ;;
    esac
    for name in server client-a; do
        principal=nfs/$name.glidenfs.test@$realm
        kadmin.local addprinc -randkey "$principal" >/dev/null
        kadmin.local ktadd -k "$dir/$name.keytab" -norandkey "$principal" >/dev/null
    done
    export GLIDENFS_KDC_PORT=$port GLIDENFS_GUEST_REALM=$dir
    if [[ $1 == --persistent-restart ]]; then
        export GLIDENFS_SIGNED_RESTART=1
        set -- env -u LD_LIBRARY_PATH bash "$(dirname "$0")/linux/persistent.sh" minio remount
    elif [[ $1 == --restart-mount ]]; then
        set -- /usr/bin/python3 -B "$(dirname "$0")/restart_mount.py" "$2" --krb5i --probe "$3"
    else
        set -- /usr/bin/python3 -B "$(dirname "$0")/krb5i.py" --mount "$2"
    fi
fi
krb5kdc -n >"$dir/kdc.log" 2>&1 &
kdc_pid=$!
for attempt in {1..100}; do
    if ! kill -0 "$kdc_pid" 2>/dev/null || (( attempt == 100 )); then
        cat "$dir/kdc.log" >&2
        exit 1
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then break; fi
    sleep 0.05
done
# One DIR collection holding both principals: a client that must act as either (the row evidence
# recorder, verify/EVIDENCE.md "Two principals") points KRB5CCNAME at it and acquires a credential by name.
mkdir -m 700 "$dir/collection"
export GLIDENFS_CCACHE_COLLECTION=DIR:$dir/collection
for name in alice bob; do
    kinit -k -t "$dir/$name.keytab" -c "FILE:$dir/$name.ccache" "$name@$realm"
    kvno -c "FILE:$dir/$name.ccache" -k "$KRB5_KTNAME" "nfs/localhost@$realm" >/dev/null
    kinit -k -t "$dir/$name.keytab" -c "DIR::$dir/collection/tkt$name" "$name@$realm"
done
rm -- "$dir/alice.keytab" "$dir/bob.keytab"
if [[ ${GLIDENFS_GUEST_REALM:-} == "$dir" ]]; then
    export KRB5_KTNAME=FILE:$dir/server.keytab
fi
"$@" <&0 &
test_pid=$!
status=0
wait "$test_pid" || status=$?
test_pid=
exit "$status"
