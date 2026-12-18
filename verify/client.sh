#!/usr/bin/env bash
# One isolated Linux kernel client for the verifier's mounted tests.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
port=${1:-}
name=${2:-}
if [[ $# != 3 || ! $port =~ ^[1-9][0-9]{3,4}$ || ! $name =~ ^client-[ab]$ ]] ||
    ((port < 1024 || port > 65535)) || [[ $3 != sqlite && $3 != recall && $3 != krb5i && ( ! -x $3 || ! -f $3 ) ]]; then
    echo 'usage: verify/client.sh PORT client-a|client-b TRUSTED_TEST_EXECUTABLE|sqlite|recall|krb5i' >&2
    exit 2
fi
if [[ $3 == krb5i ]]; then
    [[ $name == client-a && ${GLIDENFS_GUEST_REALM:-} =~ ^/dev/shm/glidenfs-kerberos\.[[:alnum:]]{8}$ &&
        ${GLIDENFS_KDC_PORT:-} =~ ^[0-9]{4,5}$ ]] || exit 2
    export TMPDIR=/dev/shm
    unset LD_LIBRARY_PATH
fi
# shellcheck source=verify/linux/image.sh
source "$(dirname "$0")/linux/image.sh"
test -x /usr/bin/nc
install -m755 "$(dirname "$0")/linux/client-init" "$root/init"
echo "$name" >"$root/client-name"
if [[ ${GLIDENFS_TRACE_RESTART:-0} == 1 ]]; then touch "$root/trace-restart"; fi
if [[ -n ${GLIDENFS_CLIENT_TIMEO:-} ]]; then
    [[ $GLIDENFS_CLIENT_TIMEO =~ ^[1-9][0-9]{0,2}$ ]] && ((GLIDENFS_CLIENT_TIMEO <= 600)) || exit 2
    echo "$GLIDENFS_CLIENT_TIMEO" >"$root/timeo"
fi
case "${CACHE_PROFILE:-normal}" in
    normal|positive|lookup|revalidate) echo "${CACHE_PROFILE:-normal}" >"$root/cache-profile" ;;
    *) exit 2 ;;
esac
add_tool "$(command -v mount.nfs)" mount.nfs
modules=(nfsv4)
forward="guestfwd=tcp:10.0.2.100:2049-cmd:/usr/bin/nc -N -n 127.0.0.1 $port"
if [[ $3 == sqlite ]]; then
    add_sqlite
    if [[ ${GLIDENFS_SQLITE_TRACE:-0} == 1 && $name == client-b ]]; then
        add_tool "$(command -v strace)" strace
    fi
    install -m755 "$(dirname "$0")/linux/sqlite-client" "$root/bin/probe"
elif [[ $3 == recall ]]; then
    install -m755 "$(dirname "$0")/linux/recall-client" "$root/bin/probe"
elif [[ $3 == krb5i ]]; then
    modules+=(cts rpcsec_gss_krb5)
    add_tool "$(command -v rpc.gssd)" rpc.gssd
    add_tool /lib/x86_64-linux-gnu/libgcc_s.so.1 libgcc_s.so.1
    prefix=${GLIDENFS_GSS_PREFIX:-}
    libs=$prefix/usr/lib/x86_64-linux-gnu
    LD_LIBRARY_PATH=$libs add_tool "$prefix/usr/sbin/gssproxy" gssproxy
    LD_LIBRARY_PATH=$libs add_tool "$libs/libverto-libev.so.1" libverto-libev.so.1
    LD_LIBRARY_PATH=$libs add_tool "$libs/gssproxy/proxymech.so" proxymech.so
    mkdir -p "$root/etc/gss/mech.d"
    sed 's|/usr/lib/x86_64-linux-gnu/gssproxy/proxymech.so|/bin/proxymech.so|' \
        "$prefix/etc/gss/mech.d/proxymech.conf" >"$root/etc/gss/mech.d/proxymech.conf"
    if [[ -n $prefix ]]; then
        cp -a "$root$libs/." "$root/bin/"
    fi
    install -m600 "$GLIDENFS_GUEST_REALM/client-a.keytab" "$root/etc/krb5.keytab"
    forward+=",guestfwd=tcp:10.0.2.101:88-cmd:/usr/bin/nc -N -n 127.0.0.1 $GLIDENFS_KDC_PORT"
else
    add_tool "$(realpath -- "$3")" probe
fi
network="user,id=net,restrict=on,$forward"
nic=virtio-net-pci,netdev=net
if [[ -n $link_dir ]]; then
    [[ -S $link_dir/$name && -f $3 ]] || exit 2
    if [[ $name == client-a ]]; then host=2; else host=3; fi
    echo "10.0.2.$host" >"$root/direct"
    network="stream,id=net,server=off,addr.type=unix,addr.path=$link_dir/$name"
    nic+=",mac=52:54:00:00:02:0$host"
fi
build_image "${modules[@]}"

# ttyS0 is the Rust program's line protocol. ttyS1 carries kernel and test logs.
exec 3<&0
qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
    -no-reboot -accel kvm -cpu host -m 512 -smp 2 \
    -serial stdio -serial "file:$tmp/diagnostics" \
    -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS1 panic=1 quiet' \
    -netdev "$network" -device "$nic" <&3 &
pid=$!
wait "$pid"
pid=
grep -q '^PROBE_OK' "$tmp/diagnostics"
