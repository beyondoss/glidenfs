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
cargo build --locked --release -p glidenfs --features krb5i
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

The local launcher syntax is

```text
glidenfs --krb5i SERVICE [--control-stdin] 127.0.0.1 PORT ROOT PRINCIPAL ...
```

Repeat the four arguments beginning with the address for each export.
Use literal principal names with explicit realms. Configure the service
keytab through the trusted launcher. Without the feature or with invalid
arguments the command must fail. Omitting `--krb5i` selects the existing
trusted fixture even in a build that includes the feature.

With `--control-stdin` the launcher owns a dedicated pipe. A line
`REVOKE PORT` ends admission to that listener. Wait for the matching
`REVOKED PORT` line before treating revocation as drained. EOF or a bad
command stops the test server. A new process is required to restore
access. The verifier requires denial of a cached slot retry, a new write
and a new connection after revocation while the second user continues
to write. The file checks cover visibility, without simulating loss of
the host or storage.

The server accepts integrity protection only. Each export holds up to
64 contexts. Negotiation expires after 30 seconds. Active contexts
expire after 180 idle seconds, one hour or their shorter GSS lifetime.
Unused contexts are collected on subsequent initialization. A client
can obtain a fresh context without replacing an NFS session. There is
no proof of a bound on native GSS allocations or of availability under
load. See [scope and trust assumptions](../ARCHITECTURE.md#kerberos-integrity-experiment).

## Linux kernel mount

Use the same binary with the [KVM prerequisites](linux/README.md),
Debian's `nfs-common`, `gssproxy`, `libverto-libev1` and `libgcc-s1`.

```sh
bash verify/kerberos.sh --mount "$PWD/target/release/glidenfs"
```

The launcher gives a disposable kernel guest its own machine principal
and keytab. Only the server gets the NFS service keytab. The guest
connects to the temporary KDC and server through two loopback forwards.
The [guest setup](linux/client-init) configures GSS Proxy to request
mutual authentication and integrity. With rpc.gssd alone the server
observed integrity without mutual authentication and refused the mount.
All client configuration stays inside the guest.

The guest checks `vers=4.1` and `sec=krb5i` in its active mount options,
reads a seeded file, creates and syncs another, then unmounts. The
launcher checks both files directly on tmpfs and requires a clean
server exit. This covers one machine principal on one export. It
doesn't test per-user credentials, encrypted traffic or storage loss.
