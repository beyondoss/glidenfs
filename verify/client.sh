#!/usr/bin/env bash
# One isolated Linux kernel client for the verifier's mounted tests.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
port=${1:-}
name=${2:-}
if [[ $# != 3 ||
    ! $port =~ ^[1-9][0-9]{3,4}$ || ! $name =~ ^client-[ab]$ ]] ||
    ((port < 1024 || port > 65535)) || [[ $3 != sqlite && $3 != recall && ( ! -x $3 || ! -f $3 ) ]]; then
    echo 'usage: verify/client.sh PORT client-a|client-b TRUSTED_TEST_EXECUTABLE|sqlite|recall' >&2
    exit 2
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
if [[ -n ${GLIDENFS_CLIENT_IOSIZE:-} ]]; then
    [[ $GLIDENFS_CLIENT_IOSIZE =~ ^[1-9][0-9]{3,6}$ ]] || exit 2
    echo "$GLIDENFS_CLIENT_IOSIZE" >"$root/iosize"
fi
case "${CACHE_PROFILE:-normal}" in
    normal|positive|lookup|revalidate) echo "${CACHE_PROFILE:-normal}" >"$root/cache-profile" ;;
    *) exit 2 ;;
esac
add_tool "$(command -v mount.nfs)" mount.nfs
modules=(nfsv4)
writer_trace=()
forward="guestfwd=tcp:10.0.2.100:2049-cmd:/usr/bin/nc -N -n 127.0.0.1 $port"
if [[ $3 == sqlite ]]; then
    add_sqlite
    if [[ ${GLIDENFS_TRACE_WRITERS:-0} == 1 ]]; then
        [[ ! -e writer.trace && ! -L writer.trace ]] || exit 2
        add_tool "$(command -v strace)" writer-trace
        modules+=(virtio_console)
        writer_trace=(-device virtio-serial-pci -chardev "file,id=writer,path=writer.trace"
            -device "virtserialport,chardev=writer,nr=1,name=writer")
    fi
    if [[ ${GLIDENFS_SQLITE_TRACE:-0} == 1 && $name == client-b ]]; then
        add_tool "$(command -v strace)" strace
    fi
    install -m755 "$(dirname "$0")/linux/sqlite-client" "$root/bin/probe"
elif [[ $3 == recall ]]; then
    install -m755 "$(dirname "$0")/linux/recall-client" "$root/bin/probe"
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
    if [[ ${GLIDENFS_CRASH_VM:-0} == 1 ]]; then network+=",reconnect-ms=100"; fi
    nic+=",mac=52:54:00:00:02:0$host"
fi
build_image "${modules[@]}"

# ttyS0 is the Rust program's line protocol. ttyS1 carries kernel and test logs.
exec 3<&0
qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
    -no-reboot -accel kvm -cpu host -m 512 -smp 2 \
    -serial stdio -serial "file:$tmp/diagnostics" \
    -kernel "$kernel" -initrd "$tmp/initrd" -append 'console=ttyS1 panic=1 quiet' \
    "${writer_trace[@]}" -netdev "$network" -device "$nic" <&3 &
pid=$!
wait "$pid"
pid=
grep -q '^PROBE_OK' "$tmp/diagnostics"
if [[ -n ${GLIDENFS_VERIFY_RESEND:-} ]]; then
    awk -v mode="$GLIDENFS_VERIFY_RESEND" '
        BEGIN {
            if (mode == "disconnect") {
                step[++n] = "oldstate=TCP_ESTABLISHED newstate=TCP_CLOSE_WAIT"
                step[++n] = "oldstate=TCP_SYN_SENT newstate=TCP_ESTABLISHED"
            }
            step[++n] = "nfs4_commit: error=-10052 (BADSESSION)"
            step[++n] = "nfs4_open_reclaim: error=0 (OK)"
            step[++n] = "nfs4_set_lock: error=0 (OK) cmd=SETLK:WRLCK"
            step[++n] = "nfs4_state_lock_reclaim:"
            step[++n] = "nfs4_reclaim_complete: error=0 (OK)"
            step[++n] = "nfs4_commit: error=0 (OK)"
            step[++n] = "nfs4_write: error=0 (OK)"
            step[++n] = "nfs4_write: error=0 (OK)"
            step[++n] = "nfs4_commit: error=0 (OK)"
            step[++n] = "nfs4_unlock: error=0 (OK)"
        }
        i < n && index($0, step[i+1]) { i++ }
        END {
            if (i != n) {
                print "missing ordered kernel event " step[i+1]
                exit 1
            }
        }
    ' "$tmp/diagnostics" >&2
fi
