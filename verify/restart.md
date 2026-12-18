# Restart under a live lock

Use disposable storage only. Run from the workspace root as an
unprivileged Linux user. The Python driver uses the standard library.
The local test needs ext4 under `target/` with creation times and native
file handles available. The mounted tests also need the [KVM fixture](linux/README.md).

```sh
cargo build --locked --release -p glidenfs --features krb5i
cargo build --locked -p glidenfs-verify --bin mount-probe
server=$PWD/target/release/glidenfs
python3 -B verify/restart.py "$server"
python3 -B verify/restart.py "$server" --namespace
python3 -B verify/restart.py "$server" --edges
python3 -B verify/restart.py "$server" --expiry
python3 -B verify/restart_mount.py "$server"
```

For signed wire tests, use the [disposable Kerberos realm](kerberos.md)
with the same release binary. Each server restart creates fresh GSS
contexts for both users and checks refusal on the other user's listener.

```sh
bash verify/kerberos.sh /usr/bin/python3 -B verify/restart.py "$server" --krb5i
for case in --edges --namespace --expiry; do
    bash verify/kerberos.sh /usr/bin/python3 -B verify/restart.py "$server" --krb5i "$case"
done
```

[The wire client](restart.py) launches one server with two exports.
It holds a real OPEN and byte-range lock, verifies that another client
sees the conflict, writes with FILE_SYNC, replaces a name and moves the
directory. It sends SIGKILL, checks the backing data and starts the
same server again. Before any LOOKUP, the client presents its saved
file, directory, export and pseudo handles. The old session must fail.
The client reclaims its open and lock. Another client must observe the
specific conflicting owner until LOCKU. The observer checks the write
verifier changes across restart. These checks include fixture-specific
expectations, including fileid equal to the backing inode on real files.

* `--namespace` moves a directory after recovery indexing and before
  resolving descendant handles. It checks LOOKUPP, hard links, a
  symlink and a FIFO.
* `--edges` tests refusal of premature opens and reads, unknown owners,
  changed verifiers, attempts after global completion and a second
  crash while grace is still active.
* `--expiry` waits 92 seconds, lets another client acquire the file,
  then kills the server again. Only the successor may reclaim.
* `--ephemeral` omits recovery for the negative control. A failure is
  expected. `--identity-only` skips reclamation and cannot qualify it.

[The mounted test](restart_mount.py) keeps two independent Linux guests
mounted. It requires an update through the original locked descriptor,
file sync, exclusion of the other kernel, unlock, handoff, independent
readback and clean client unmounts. It measures elapsed time from
reaping the killed server through the second observed conflict on
local ext4. This test runs outside the pinned pynfs suite and gives
no credit toward its 11 reboot cases.

## Live GlideFS remount

```sh
python3 -B verify/restart_mount.py "$server" --glidefs "$GLIDEFS"
python3 -B verify/restart_mount.py "$server" --glidefs "$GLIDEFS" --direct
```

Use a trusted GlideFS binary that supports the [memory object
store](linux/glide.sh). The [server guest](linux/restart-init) runs
GlideNFS under UID 1000. A fresh ext4 volume on GlideFS NBD contains
the export, its key and the client snapshot. The guest kills the NFS
process, cleanly unmounts and remounts that volume, compares the key
and nonempty client snapshot privately and restarts GlideNFS. It checks
the inode, length and SHA-256 directly on ext4 at each handoff.
Elapsed time includes the remount. Set `GLIDENFS_CLIENT_TIMEO` in
deciseconds to test the effect of a different client RPC timeout.
The guest verifies any requested override in the mounted options.

The first command forwards TCP through QEMU user networking and nc.
The second connects the same three guests over private Ethernet using
QEMU stream sockets and hub ports. It requires writable /dev/shm and
uses no host network interface for NFS. Both measure from the host's
restart request through a synced write on the held descriptor, a backing
read and a second conflict. Lock handoff and shutdown must also pass
but occur after the timer stops.

Set `GLIDENFS_TRACE_RESTART=1` to collect NFSv4, RPC transmit and TCP
state events in both client guests. Compare disconnect, sequence setup,
BADSESSION, CREATE_SESSION, reclaim and completion within each guest's clock.

GlideFS remains online. This cannot establish recovery from storage
failure, power loss or loss of a local cache. The memory fixture fails
the run if GlideFS exits unsuccessfully or reports a storage error,
even after both client unmounts. For a separate storage guest and
independent readback, use the [disk-backed test](linux/persistent.md#mounted-restart-and-clean-reopen).

## Server contract

The optional `--recovery` flag precedes all other server arguments.
For each trusted private ROOT directory the launcher provisions
`v000/` and a distinct `.glidenfs-key` with 32 random bytes, one link,
owned by the server UID and mode 0600. The server manages
`.glidenfs-clients` and its staging file next to the export. Keep the
entire directory together. A missing snapshot authorizes no reclaims.
An invalid snapshot prevents startup. Never reuse a key for a clone,
rollback or replacement. Fence competing writers before activation.
The advisory lock on the export directory provides only local exclusion.
Do not alternate between ephemeral and recovery servers on the same data.

Mounted tests use trusted AUTH_SYS clients. See [architecture](../ARCHITECTURE.md#restart-on-ext4)
for admission limits and the assumption of honest reclaim requests.
See [measured outcomes](results.md) for build-specific evidence.
