#!/usr/bin/env bash
# Boot a fresh Linux nfsd on disposable ext4 images. See linux/README.md.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
port=${1:-}
if [[ $# -lt 1 || $# -gt 4 || ! $port =~ ^[1-9][0-9]{3,4}$ ]] || ((port < 1024 || port > 65535)); then
    echo 'usage: verify/linux.sh PORT [CANDIDATE] [GLIDEFS]' >&2
    exit 2
fi
fault=${GLIDENFS_FAULT:-0}
restart=${GLIDENFS_RESTART:-0}
reclaim=${GLIDENFS_RECLAIM:-0}
crash=${GLIDENFS_CRASH_VM:-0}
storage_cut=${GLIDENFS_CRASH_STORAGE:-0}
budget=${GLIDENFS_TRACE_BUDGET:-0}
rows=${GLIDENFS_ROWS_RESTART:-0}
if [[ $budget != 0 && ( $budget != 1 || $# -gt 2 || $fault != 0 || $restart != 0 ||
    -n ${SUITE_DIR:-} || ${GLIDENFS_SQLITE:-0} != 0 || ${GLIDENFS_TRACE_MOVES:-0} != 0 ||
    ${GLIDENFS_TRACE_COMMIT:-0} != 0 || ! ${GLIDENFS_BUDGET_TRIAL:-} =~ ^[0-9]+$ ) ]]; then
    echo 'COMMIT budget tracing requires a dedicated raw ext4 guest and decimal GLIDENFS_BUDGET_TRIAL.' >&2
    exit 2
fi
if [[ $rows != 0 && ( $rows != 1 || $# != 2 || $fault != 0 || $restart != 0 || $reclaim != 0 ||
    $crash != 0 || $storage_cut != 0 || $budget != 0 || -n ${SUITE_DIR:-} ||
    ${GLIDENFS_SQLITE:-0} != 0 || ${GLIDENFS_TRACE_MOVES:-0} != 0 || ${GLIDENFS_TRACE_COMMIT:-0} != 0 ||
    ${GLIDENFS_GUEST_SIGNED_LOAD:-0} != 0 ) ]]; then
    echo 'Row restarts need a plain two-argument guest with no other profile.' >&2
    exit 2
fi
if [[ $restart != 0 && ( $restart != 1 || $# -lt 3 || -z $2 || ( $# == 3 && -z $3 ) ||
    $fault != 0 || -n ${SUITE_DIR:-} || ${GLIDENFS_SQLITE:-0} != 0 ) ]]; then
    echo 'Restart requires a disposable candidate guest with GlideFS backing.' >&2
    exit 2
fi
if [[ $fault != 0 && ( $fault != 1 || $# -gt 2 || -n ${SUITE_DIR:-} ) ]]; then
    echo 'Writeback fault tests require GLIDENFS_FAULT=1 and a disposable raw volume.' >&2
    exit 2
fi
neighbor=${GLIDENFS_FAULT_NEIGHBOR_PORT:-}
overlap=0
if [[ $fault == 1 && ${GLIDENFS_FAULT_TRIAL:-} =~ ^[0-9]+-(same|different)$ ]]; then
    [[ ! -v GLIDENFS_FAULT_NEIGHBOR_PORT ]] || exit 2
    overlap=1
elif [[ $fault == 1 && -n ${2:-} ]]; then
    if [[ ! $neighbor =~ ^[1-9][0-9]{3,4}$ ]] || ((neighbor < 1024 || neighbor > 65535 || neighbor == port)); then
        echo 'Candidate writeback faults require a distinct GLIDENFS_FAULT_NEIGHBOR_PORT.' >&2
        exit 2
    fi
elif [[ -v GLIDENFS_FAULT_NEIGHBOR_PORT ]]; then
    echo 'The neighbor port is only for candidate writeback faults.' >&2
    exit 2
fi
# shellcheck source=verify/linux/image.sh
source "$(dirname "$0")/linux/image.sh"
if [[ $reclaim != 0 ]]; then
    [[ $reclaim == 1 && $# == 4 && -z $3 && -z $link_dir && -z ${SUITE_DIR:-} &&
       $restart == 0 && $crash == 0 && $storage_cut == 0 && $fault == 0 &&
       ${GLIDENFS_GUEST_SIGNED_LOAD:-0} == 0 && ${GLIDENFS_SQLITE:-0} == 0 &&
       ${GLIDENFS_TRACE_COMMIT:-0} == 0 ]] || exit 2
    add_tool "$(command -v dumpe2fs)" dumpe2fs
    install -m644 "$(dirname "$0")/linux/reclaim" "$root/reclaim"
    sha256sum "$root/reclaim" >&2
fi
if [[ $storage_cut != 0 ]]; then
    [[ $storage_cut == 1 && $crash == 1 && $# == 4 ]] || exit 2
    touch "$root/storage-cut"
fi
if [[ $crash != 0 ]]; then
    [[ $crash == 1 && $restart == 1 && -n $link_dir ]] || exit 2
    add_tool "$(command -v dumpe2fs)" dumpe2fs
fi
network=(-netdev "user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:$port-:2049")
# A second export on its own port and its own disk: GlideNFS serves it as a second listener, Linux nfsd as a
# second export of the one server (verify/EVIDENCE.md "Two exports").
second=${GLIDENFS_SECOND_EXPORT_PORT:-}
drives=()
if [[ -n $second ]]; then
    if [[ ! $second =~ ^[1-9][0-9]{3,4}$ ]] || ((second < 1024 || second > 65535 || second == port)) ||
       [[ -n $neighbor || $fault != 0 || $restart != 0 || $budget != 0 || $crash != 0 || -n ${SUITE_DIR:-} ||
          ${GLIDENFS_SQLITE:-0} != 0 || ${GLIDENFS_TRACE_COMMIT:-0} != 0 ]]; then
        echo 'A second export needs a distinct port and a plain guest.' >&2
        exit 2
    fi
    network[1]+=",hostfwd=tcp:127.0.0.1:$second-:2050"
    touch "$root/second"
    drives=(-drive "file=$tmp/second.img,format=raw,if=virtio")
fi
if [[ -n $neighbor ]]; then
    network[1]+=",hostfwd=tcp:127.0.0.1:$neighbor-:2050"
    install -m644 "$(dirname "$0")/linux/fault-neighbor" "$root/fault-neighbor"
    sha256sum "$root/fault-neighbor" >&2
fi
if [[ -n $link_dir ]]; then
    [[ $restart == 1 ]] || exit 2
    touch "$root/direct"
    network=(-netdev "hubport,id=net,hubid=0")
    for client in client-a client-b; do
        network+=(-netdev "stream,id=$client,server=on,addr.type=unix,addr.path=$link_dir/$client"
            -netdev "hubport,id=hub-$client,hubid=0,netdev=$client")
    done
fi
install -m755 "$(dirname "$0")/linux/init" "$root/init"
install -m644 "$(dirname "$0")/linux/server" "$root/server"
if [[ ${GLIDENFS_TRACE_COMMIT:-0} == 1 ]]; then
    [[ $# == 4 && $restart == 0 && ${GLIDENFS_SQLITE:-0} == 0 ]] || exit 2
    install -m644 "$(dirname "$0")/linux/sync.awk" "$root/trace-commit"
    if [[ ${GLIDENFS_CACHE_WRITEBACK:-0} == 1 ]]; then
        [[ ${GLIDENFS_TRACE_WRITERS:-0} == 1 && ${GLIDENFS_STORAGE_VM:-0} == 1 ]] || exit 2
        add_tool /usr/sbin/filefrag extent-filefrag
    fi
elif [[ $budget == 1 ]]; then
    install -m644 "$(dirname "$0")/linux/sync.awk" "$root/trace-budget"
    echo "$GLIDENFS_BUDGET_TRIAL" >"$root/budget-trial"
    sha256sum "$root/trace-budget" >&2
fi
if [[ $rows == 1 ]]; then
    install -m644 "$(dirname "$0")/linux/rows-restart" "$root/rows-restart"
    sha256sum "$root/rows-restart" >&2
fi
if [[ $restart == 1 ]]; then
    install -m755 "$(dirname "$0")/linux/restart-init" "$root/restart-init"
    sha256sum "$root/restart-init" >&2
    if [[ ${GLIDENFS_SIGNED_RESTART:-0} == 1 ]]; then
        [[ $# == 4 && $tmp == /dev/shm/* && -n $link_dir &&
           ${GLIDENFS_GUEST_REALM:-} =~ ^/dev/shm/glidenfs-kerberos\.[[:alnum:]]{8}$ &&
           $(stat -c '%u:%a' "$GLIDENFS_GUEST_REALM") == "$EUID:700" ]] || exit 2
        install -m600 "$GLIDENFS_GUEST_REALM/server.keytab" "$root/server.keytab"
    fi
fi
if [[ ${GLIDENFS_SQLITE:-0} == 1 ]]; then add_sqlite; fi
if [[ -n ${SUITE_DIR:-} ]]; then
    [[ $SUITE_DIR =~ ^suite-[0-9a-f]{16}$ ]] || { echo "Invalid SUITE_DIR" >&2; exit 2; }
    echo "$SUITE_DIR" >"$root/suite-dir"
    if [[ ${SUITE_TREE:-0} == 4 ]]; then
        [[ $# -le 2 && ${GLIDENFS_SQLITE:-0} == 0 ]] || exit 2
        install -m644 "$(dirname "$0")/linux/suite-reboot" "$root/suite-reboot"
        sha256sum "$root/suite-reboot" >&2
    elif [[ ${SUITE_TREE:-0} == 5 || ${SUITE_TREE:-0} == 6 ]]; then
        [[ $# -le 2 && ${GLIDENFS_SQLITE:-0} == 0 ]] || exit 2
        echo "$SUITE_TREE" >"$root/suite-tree"
    elif [[ ${SUITE_TREE:-0} == 3 ]]; then
        # Special inodes are created only on a disposable raw guest disk.
        [[ $# -le 2 && ${GLIDENFS_SQLITE:-0} == 0 ]] || exit 2
        add_tool "$(command -v nc.openbsd)" tree-socket
        echo 3 >"$root/suite-tree"
    elif [[ ${SUITE_TREE:-0} == 1 || ${SUITE_TREE:-0} == 2 ]]; then
        echo "$SUITE_TREE" >"$root/suite-tree"
    fi
fi
for name in exportfs nfsdcld rpc.mountd; do
    add_tool "$(command -v "$name")" "$name"
done
if [[ -n ${2:-} ]]; then
    add_tool "$(realpath -e "$2")" glidenfs
    add_tool "$(command -v setpriv)" setpriv
    # The candidate runs as it ships, handed over by glidenfs-prepare, unless a
    # step names the seam that needs the unconfined fixture entry.
    if [[ -n ${GLIDENFS_GUEST_FIXTURE:-} ]]; then
        echo "SERVER fixture: $GLIDENFS_GUEST_FIXTURE" >&2
    else
        [[ -x ${GLIDENFS_PREPARE:-} ]] ||
            { echo 'GLIDENFS_PREPARE must name glidenfs-prepare for a confined candidate.' >&2; exit 2; }
        add_tool "$(realpath -e "$GLIDENFS_PREPARE")" glidenfs-prepare
        # prepare runs these by their full paths; PID 1 keeps busybox's mount.
        mkdir -p "$root/usr/bin"
        for name in mount getent; do
            add_tool "$(realpath -e "/usr/bin/$name")" "host-$name"
            mv "$root/bin/host-$name" "$root/usr/bin/$name"
        done
        # Nothing is printed: the recorded readers take the guest's stderr line by
        # line, and bin/glidenfs-prepare among the tool hashes says it is confined.
        touch "$root/confined"
    fi
    if [[ ${GLIDENFS_TRACE_MOVES:-0} == 1 ]]; then
        [[ $# == 2 && $fault == 0 && -z ${SUITE_DIR:-} && ${GLIDENFS_SQLITE:-0} == 0 ]] || exit 2
        add_tool "$(command -v strace)" strace
        install -m644 "$(dirname "$0")/linux/moves.awk" "$root/trace-moves"
    fi
fi
modules=(virtio_blk ext4 nfsd)
if [[ ${GLIDENFS_GUEST_SIGNED_LOAD:-0} == 1 ]]; then
    # Two arguments with a second export: the row evidence guest (verify/EVIDENCE.md "Two principals").
    [[ ( $# == 4 || ( $# == 2 && -n $second ) ) && $restart == 0 && $fault == 0 && -z ${SUITE_DIR:-} &&
       ${GLIDENFS_SQLITE:-0} == 0 && $tmp == /dev/shm/* &&
       ${KRB5_KTNAME:-} =~ ^FILE:/dev/shm/glidenfs-kerberos\.[[:alnum:]]{8}/nfs\.keytab$ ]] || exit 2
    install -m600 "${KRB5_KTNAME#FILE:}" "$root/load.keytab"
    modules+=(cts rpcsec_gss_krb5)
    if [[ -z $2 ]]; then
        # gssproxy hands nfsd the client principal rpc.svcgssd does not (nfs4state.c refuses SP4_MACH_CRED
        # with SERVERFAULT when the credential has none).
        prefix=${GLIDENFS_GSS_PREFIX:-}
        libs=$prefix/usr/lib/x86_64-linux-gnu
        LD_LIBRARY_PATH=$libs add_tool "$prefix/usr/sbin/gssproxy" gssproxy
        LD_LIBRARY_PATH=$libs add_tool "$libs/libverto-libev.so.1" libverto-libev.so.1
        # libverto finds its backend in the directory of libverto.so.1 itself.
        verto=$(find "$root" -name libverto.so.1 -print -quit)
        [[ -n $verto ]] || exit 1
        install -m755 "$libs/libverto-libev.so.1" "$(dirname "$verto")/libverto-libev.so.1"
        if [[ -n $prefix ]]; then
            cp -a "$root$libs/." "$root/bin/"
        fi
        lib=/usr/lib/x86_64-linux-gnu/libnfsidmap/nsswitch.so
        install -Dm755 "$lib" "$root$lib"
    fi
fi
format=()
if [[ $fault == 1 ]]; then
    modules+=(dm_mod)
    format=(-b 4096)
    for name in dmsetup filefrag dd; do
        add_tool "$(command -v "$name")" "fault-$name"
    done
    install -m644 "$(dirname "$0")/linux/fault" "$root/fault"
    sha256sum "$root/fault" >&2
    if [[ $overlap == 1 ]]; then
        install -m644 "$(dirname "$0")/linux/fault-overlap" "$root/fault-overlap"
        install -m644 "$(dirname "$0")/linux/sync.awk" "$root/overlap-sync"
        sha256sum "$root/fault-overlap" "$root/overlap-sync" >&2
    else
        [[ ${GLIDENFS_FAULT_TRIAL:-} =~ ^[0-9]+-(true|false)$ ]] || exit 2
    fi
    echo "$GLIDENFS_FAULT_TRIAL" >"$root/fault-trial"
fi
build_image "${modules[@]}"
for disk in root volume ${second:+second}; do
    truncate -s 64M "$tmp/$disk.img"
    mkfs.ext4 -q "${format[@]}" "$tmp/$disk.img"
done

volume=$tmp/volume.img
if [[ $# == 4 ]]; then
    # Recovery mode. The persistent fixture owns, seeds and retains NBD.
    store=$(realpath "$(dirname "$0")/../target")
    [[ -z $3 && -S $4 && $4 == "$store"/persistent.????????/first/state/nbd &&
       $4 == "$(realpath "$4")" && $4 != *[!a-zA-Z0-9./_-]* ]] || exit 2
    volume="nbd+unix:///fixture?socket=$4"
elif [[ -n ${3:-} ]]; then
    # shellcheck source=verify/linux/glide.sh
    source "$(dirname "$0")/linux/glide.sh"
    start_glide "$(realpath -e "$3")"
fi

# A private Ethernet hub or loopback forwards, never both.
boot_vm() {
    local trace=()
    local writer_trace=0
    if [[ $storage_cut == 1 && -z ${1:-} ]]; then
        trace=(-trace enable=nbd_send_request -trace enable=nbd_receive_simple_reply -D "$link_dir/nbd.trace")
    elif [[ ${GLIDENFS_TRACE_WRITERS:-0} == 1 && $volume == nbd+unix:* ]]; then
        trace=(-trace enable=nbd_send_request -trace enable=nbd_receive_simple_reply)
        writer_trace=1
    fi
    if [[ -n ${glide_pid:-} ]]; then kill -0 "$glide_pid"; fi
    coproc VM {
        if ((writer_trace)); then
            # QEMU emits one line per event, without a clock. Keep other
            # diagnostics on stderr and the control protocol on stdout.
            exec 2> >(python3 -u -c '
import sys, time
import os
with open("nbd.trace", "x", buffering=1 if os.getenv("GLIDENFS_CACHE_WRITEBACK") == "1" else -1) as log:
    for line in sys.stdin:
        if line.startswith(("nbd_send_request ", "nbd_receive_simple_reply ")):
            print(time.monotonic_ns(), line, end="", file=log)
        else:
            sys.stderr.write(line)
')
        fi
        exec qemu-system-x86_64 -nodefaults -no-user-config -display none -monitor none \
            -no-reboot -accel kvm -cpu host -m 512 -smp 2 -serial stdio \
            -kernel "$kernel" -initrd "$tmp/initrd" -append "console=ttyS0 panic=1 quiet${1:-}" \
            -drive "file=$tmp/root.img,format=raw,if=virtio" \
            -drive "file=$volume,format=raw,if=virtio" "${drives[@]}" \
            "${trace[@]}" "${network[@]}" \
            -device virtio-net-pci,netdev=net
    }
    pid=$VM_PID
    input=${VM[1]}
    output=${VM[0]}
}
boot_vm
cut=0
before=
trap 'echo observe >&"$input"' USR1
if [[ $crash == 1 || $reclaim == 1 ]]; then
    # Bash can resume a blocked serial read after a trap. Kill the VM here
    # so that its output pipe closes even if the guest never speaks again.
    trap '[[ -n $before && $cut == 0 ]] || exit 1; cut=1; kill -KILL "$pid"' USR2
elif [[ $rows == 1 ]]; then
    trap 'echo restart >&"$input"' USR2
    trap 'echo crash >&"$input"' URG
elif [[ $restart == 1 ]]; then
    trap 'echo restart >&"$input"' USR2
elif [[ $fault == 1 ]]; then
    trap 'echo writeback >&"$input"' USR2
    if [[ $overlap == 1 ]]; then
        trap 'echo release >&"$input"' URG
    else
        trap 'echo reattach >&"$input"' URG
    fi
elif [[ ${GLIDENFS_SQLITE:-0} == 1 ]]; then
    trap 'echo sqlite-raw >&"$input"' USR2
elif [[ ${GLIDENFS_TRACE_COMMIT:-0} == 1 ]]; then
    trap 'echo trace-held >&"$input"' URG
    trap 'echo trace-commit >&"$input"' USR2
elif [[ $budget == 1 ]]; then
    trap 'echo trace-budget-final >&"$input"' USR1
    trap 'echo trace-budget >&"$input"' USR2
elif [[ -x $root/bin/strace ]]; then
    trap 'echo trace-moves >&"$input"' USR2
elif [[ ${SUITE_TREE:-0} == 6 && -n ${SUITE_DIR:-} ]]; then
    trap 'echo commit-access >&"$input"' USR2
elif [[ ${SUITE_TREE:-0} == 3 && -n ${SUITE_DIR:-} ]]; then
    trap 'echo moved-device >&"$input"' USR2
elif [[ $# == 2 && -z ${SUITE_DIR:-} ]]; then
    trap 'echo directory-name >&"$input"' USR2
fi
while :; do
    if [[ $cut == 1 ]]; then
        status=0
        wait "$pid" 2>/dev/null || status=$?
        pid=
        [[ $status == 137 ]]
        echo 'Server QEMU exited 137 after SIGKILL' >&2
        cut=2
        if [[ $storage_cut == 1 || $reclaim == 1 ]]; then
            echo 'OBSERVED NFS_DEAD'
            read -rt 230 command
            [[ $command == resume && -S $4 ]]
        fi
        boot_vm ' glidenfs.resume=1'
    fi
    if IFS= read -r -u "$output" line; then
        line=${line%$'\r'}
        if [[ ( $restart == 1 || $reclaim == 1 ) && $line =~ (EXT4-fs|JBD2).*(warn|error|abort|corrupt|failed)|I/O\ error ]]; then
            echo "$line" >&2
            exit 1
        fi
        case "$line" in
            RECLAIM_STATE\ *)
                [[ $reclaim == 1 && $line =~ ^RECLAIM_STATE\ ([0-9a-f-]{36})\ ([0-9a-f-]{36}\ [0-9a-f-]{36}\ [0-9a-f]{64})$ ]] || exit 1
                echo "$line" >&2
                if [[ $cut == 0 && -z $before ]]; then
                    original_boot=${BASH_REMATCH[1]}
                    before=${BASH_REMATCH[2]}
                else
                    [[ $cut == 2 && $original_boot != "${BASH_REMATCH[1]}" && $before == "${BASH_REMATCH[2]}" ]] || exit 1
                    echo resume >&"$input"
                fi ;;
            'OBSERVED RESTORED '*)
                if [[ $reclaim == 1 ]]; then
                    [[ $cut == 2 ]] || exit 1
                    trap 'echo finish >&"$input"' USR2
                fi
                echo "$line" ;;
            STATE\ *)
                [[ $crash == 1 && $line =~ ^STATE\ ([0-9a-f-]{36})\ ([0-9a-f-]{36}\ [0-9]+\ [0-9a-f]{64})$ ]] || exit 1
                if [[ $cut == 0 && -z $before ]]; then
                    original_boot=${BASH_REMATCH[1]}
                    before=${BASH_REMATCH[2]}
                else
                    [[ $cut == 2 && $original_boot != "${BASH_REMATCH[1]}" && $before == "${BASH_REMATCH[2]}" ]] || exit 1
                    echo 'New boot, unclean ext4, same UUID, key, client snapshot and synced marker' >&2
                    echo resume >&"$input"
                fi ;;
            'OBSERVED REBOOT')
                [[ $cut == 2 ]] || exit 1
                trap 'echo finish >&"$input"' USR2
                echo "$line" ;;
            'OBSERVED REMOUNT')
                [[ $restart == 1 && $crash == 0 ]] || exit 1
                trap 'echo finish >&"$input"' USR2
                echo "$line" ;;
            READY|OBSERVED\ *) echo "$line" ;;
            'FAULT HELD'|'FAULT ENTERED'|'FAULT WRITTEN'|'FAULT RELEASED'|'FAULT CHECKED')
                [[ $overlap == 1 ]] || exit 1
                echo "$line" ;;
            'FAULT EIO'|'FAULT OLD'|'FAULT UPDATED'|'FAULT REATTACHED') [[ $fault == 1 ]] || exit 1; echo "$line" ;;
            *) echo "$line" >&2 ;;
        esac
    else
        status=$?
        ((status > 128 || cut == 1)) && continue
        echo 'Linux reference guest exited unexpectedly' >&2
        exit 1
    fi
done
