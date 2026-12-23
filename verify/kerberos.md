# Disposable MIT Kerberos realm

Run as an unprivileged user on Linux with Bash, Python 3, util-linux,
and MIT Kerberos client, KDC and admin tools on PATH. On Debian these
include `krb5-user`, `krb5-kdc` and `krb5-admin-server`. No system
realm or daemon is needed.

```sh
bash verify/kerberos.sh bash -ec '
    kvno -k "$KRB5_KTNAME" nfs/localhost@GLIDENFS.TEST
    KRB5CCNAME=$GLIDENFS_BOB_CCACHE kvno -k "$KRB5_KTNAME" nfs/localhost@GLIDENFS.TEST
'
```

Replace the inner command with a trusted, foreground test. The launcher
creates fresh keys and a [TCP-only KDC](https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/kdc_conf.html)
on an ephemeral IPv4 loopback port. It verifies both service tickets
before starting the test. The command inherits the private MIT configuration
and these `FILE:` locations.

| Variable | Identity |
| --- | --- |
| `KRB5_KTNAME` | Service keytab for `nfs/localhost@GLIDENFS.TEST` |
| `KRB5CCNAME` | Tickets for `alice@GLIDENFS.TEST` |
| `GLIDENFS_BOB_CCACHE` | Tickets for `bob@GLIDENFS.TEST` |

The launcher stops the KDC and removes its private directory in
`/dev/shm` on exit. All processes share the invoking UID. A successful
smoke run checks ticket issuance and keytab validation only. NFS
authentication, permission enforcement and tenant isolation need
independent server tests.

## Signed NFSv4.1 operations

Build with the optional `krb5i` feature. On Debian the additional
dependencies are `libkrb5-dev`, `libclang-dev`, `pkg-config` and
`python3-gssapi`. With the tools above installed, run from the repository root

```sh
cargo build --locked --release -p glidenfs --features krb5i,fixture
bash verify/kerberos.sh /usr/bin/python3 verify/krb5i.py "$PWD/target/release/glidenfs"
```

The [client](krb5i.py) uses Python GSSAPI and independently encodes
[RPCSEC_GSS v1](https://www.rfc-editor.org/rfc/rfc2203.html). The server
uses the Rust libgssapi binding. Both rely on MIT Kerberos for the
mechanism. No server XDR or NFS state code is shared. The test launches
one server with two exports on loopback. Each contains a file at
`v000/payload` with a different 37-byte value. The client verifies
the handshake, signatures, NFS sessions, reads, security discovery,
FILE_SYNC writes, reconnect and replay. It checks the actual backing
bytes after overwriting the file through a different slot. Repeating the
original request must return its original result without undoing that
overwrite. Both principals must be denied the other's export.

After reconnecting, both clients create `v000/special`. One requests
a FIFO and one requests a socket. Each reads the new type and mode
in the same COMPOUND and repeats the request on the same NFS slot
with fresh RPC protection. The decoded NFS response must be identical.
The host checks both types and modes independently with `lstat`.

The local launcher syntax is

```text
glidenfs [--cgroup DIR MEMORY_BYTES THREADS] [--recovery] --krb5i SERVICE [--krb5-services LIST] [--control-stdin] 127.0.0.1 PORT ROOT PRINCIPAL ...
```

`LIST` names the accepted services among `krb5`, `krb5i` and `krb5p`, comma separated; the default is `krb5i,krb5p`. A call under a refused service runs, but every put-filehandle operation answers NFS4ERR_WRONGSEC unless SECINFO or SECINFO_NO_NAME follows, which lists the accepted services. The in-process tests of all three services run with `bash verify/kerberos.sh cargo test -p glidenfs --features krb5i`.
Repeat the four arguments beginning with the address for each export.
Use literal principal names with explicit realms. Configure the service
keytab through the trusted launcher. Without the feature or with invalid
arguments the command must fail. Omitting `--krb5i` selects the existing
trusted fixture even in a build that includes the feature.

With `--control-stdin` the launcher owns a dedicated pipe. A line
`REVOKE PORT` ends admission to that listener. Wait for the matching
`REVOKED PORT` line before treating revocation as drained. EOF or a bad
command stops the test server. Every controlled export requires a
private root on the same mount as its data, including when `--recovery`
is omitted. Acknowledged revocation survives a process restart in either
mode. The verifier requires denial of a cached slot retry, a new write
and a new connection after revocation while the second user continues
to write. The file checks cover visibility, without simulating loss of
the host or storage.

Each export holds up to
64 contexts. Negotiation expires after 30 seconds. Active contexts
expire after 180 idle seconds, one hour or their shorter GSS lifetime.
Unused contexts are collected on subsequent initialization. A client
can obtain a fresh context without replacing an NFS session. There is
no proof of a bound on native GSS allocations or of availability under
load. See [scope and trust assumptions](../ARCHITECTURE.md#kerberos-integrity-experiment).

## Linux kernel mount

Use the same binary with the [KVM prerequisites](linux/README.md),
Debian's `nfs-common` and `libgcc-s1`, and for the GSS Proxy case
`gssproxy` and `libverto-libev1`.

```sh
bash verify/kerberos.sh --mount "$PWD/target/release/glidenfs"
```

The launcher gives a disposable kernel guest its own machine principal
and keytab. Only the server gets the NFS service keytab. The guest
connects to the temporary KDC and server through two loopback forwards.
The [guest setup](linux/client-init) runs a plain `rpc.gssd`, as a stock
client does: it asks for no mutual authentication, and sets its context up
from an unprivileged source port. The server requires neither mutual
authentication nor a privileged port of RPCSEC_GSS. With
`GLIDENFS_CLIENT_GSSPROXY=1` gssd goes through GSS Proxy, which is configured
to request mutual authentication too. All client configuration stays inside
the guest.

An export advertises a `maxread` and `maxwrite` of 256 KiB under Kerberos:
its channel is smaller than the 1 MiB of the other exports, and a Linux 6.12
client sizes its WRITE by the attribute alone.

The guest checks `vers=4.1` and `sec=krb5i` in its active mount options,
reads a seeded file, creates and syncs another, then unmounts. The
launcher checks both files directly on tmpfs and requires a clean
server exit. This covers one machine principal on one export. It
doesn't test per-user credentials, encrypted traffic or storage loss.

## Two mounted clients across a restart

Use the same prerequisites plus Linux tracefs and a filesystem supporting
the [restart fixture](restart.md) under `target/`.

```sh
cargo build --locked -p glidenfs-verify --bin mount-probe
bash verify/kerberos.sh --restart-mount "$PWD/target/release/glidenfs" "$PWD/target/debug/mount-probe"
```

Two disposable kernels use separate copies of the same temporary
machine keytab. Each checks its own `sec=krb5i` mount and a distinct
`nfs4_unique_id`. The server gives that principal one grant on one
export. While A holds a write lock, B must observe a conflict. The
controller checks two distinct eligible owners in the version 2
recovery snapshot before SIGKILL and verifies it stayed unchanged
before starting the replacement. Both clients stay mounted.

Each kernel trace must show successful EXCHANGE_ID, CREATE_SESSION and
RECLAIM_COMPLETE after the initial lock attempt. A must reclaim its
open and write lock, update the held file and sync it. B must still
observe two conflicts before handoff. The controller checks the inode
and contents directly, then requires both unmounts and a clean server
exit. The reported interval starts when the controller reaps the old
server and ends after the second post-restart conflict.

This exercises recovery with a fresh server context table and one
shared machine identity. It does not test separate user identities,
credential rotation, storage restart or a specific WRITE stability
level on the wire.

## Signed recovery after loss of both VMs

Set up the [persistent storage fixture](linux/persistent.md#losing-both-vms-with-the-cache-disk-intact)
including its MinIO and GlideFS binaries. Use the same candidate and
probe as above.

```sh
export CANDIDATE="$PWD/target/release/glidenfs" PROBE="$PWD/target/debug/mount-probe"
GLIDENFS_CRASH_VM=1 GLIDENFS_CRASH_STORAGE=1 GLIDENFS_LOCAL_REPLAY=1 \
    bash verify/kerberos.sh --persistent-restart
```

The two client guests reach the NFS VM over private Ethernet. Each
has a second restricted interface forwarding only the test KDC.
The NFS VM receives only its service keytab in its memory image.
Before restarting the server, the guest checks that the original key,
two eligible client records, filesystem UUID and synced bytes survived.
Both clients must pass the same ordered kernel trace checks as above.
The controller also checks the saved cache disk before replay and the
full volume after drain and restart with an empty cache.

This retains the cache disk and the test KDC. The guest's Kerberos
replay cache is volatile. This experiment establishes no replay
protection across VM loss, tenant separation between users or recovery
after losing the storage device.

## Revocation across restart

Use `--krb5i SERVICE --control-stdin`. To also recover open files
and locks, prepend `--recovery` and use the
[recovery layout](restart.md). Keep each `ROOT` under launcher control,
owned by the server UID and writable only by it. Keep `ROOT/v000` on
the same mount. Only the contents of `v000` are exported. Treat
`ROOT/.glidenfs-revoked` as permanent. All builds check for this name
under the volume lock before opening recovery state. A retired listener
closes TCP connections even after a port, principal or mode change.

After `REVOKED PORT`, both the marker and its parent have been synced.
A repeated command during a pending revocation shares its reply.
A later repeat receives the same result. On `REVOKE_FAILED PORT`, the
running server keeps the grant closed, and other grants remain usable.
If the positive reply is missing, keep the volume fenced across restart.
Do not roll back the private directory, remove the marker or serve the
data through an older binary. There is no online re-grant operation.

Run the [restart check](revocation.py) as an unprivileged user with
`target` on ext4. The [fault test](linux/revocation.sh) also requires
the [guest prerequisites](linux/README.md) and strace with syscall
injection support. It checks that both reservation barriers stop
startup on IO failure. It then starts the unprivileged server normally
and attaches the guest tracer after READY to isolate revocation syncs.

```sh
cargo build --locked --release -p glidenfs --features krb5i,fixture
server="$PWD/target/release/glidenfs"
cargo build --locked --release -p glidenfs --features fixture --target-dir target/unsigned
bash verify/kerberos.sh /usr/bin/python3 -B verify/revocation.py "$server" "$PWD/target/unsigned/release/glidenfs"
bash verify/kerberos.sh bash verify/linux/revocation.sh "$server"
```

To exercise storage death, configure the disposable
[MinIO storage fixture](linux/persistent.md) with `GLIDEFS`, `MINIO`
and, if needed, `MINIO_TEST_ADAPTER` pointing to absolute executable
paths. Each run retains private disk images under `target`. The
server guest uses loopback and its own disposable service keytab.

```sh
bash verify/kerberos.sh bash verify/linux/revocation.sh "$server" nfs
bash verify/kerberos.sh bash verify/linux/revocation.sh "$server" nfs-drained
```

The [driver](linux/revoke-cut.py) starts two listeners on separate
directories of one ext4 volume. Both answer RPC NULL before the cut.
`nfs-drained` also requests a GlideFS drain after the keys and random
witness have reached ext4 and before sending the revocation command.
Upon reading `REVOKED 2049` the driver requests a storage VM kill
with the NBD connection still open, then kills the server VM.
The existing [recovery driver](linux/recovery.sh) restarts GlideFS
with the original cache disk, reads the volume and replays the ext4
journal in another guest. The driver compares the keys and witness
against their original hashes with debugfs and checks the marker.
It boots the same binary without a controller against a copy of the
recovered image. Both ports must listen, the first must close the
connection and the second must return the complete RPC NULL reply.
This exercises admission. The separate Python GSS client checks
signed file operations. Neither test covers recovery from objects
alone or the loss of the cache disk.
