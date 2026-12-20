# Restart under a live lock

Use disposable storage only. Run from the workspace root as an
unprivileged Linux user. The Python driver uses the standard library.
The local test needs ext4 under `target/` with creation times and native
file handles available. The mounted tests also need the [KVM fixture](linux/README.md).

```sh
cargo build --locked --release -p glidenfs --features krb5i,fixture
cargo build --locked -p glidenfs-verify --bin mount-probe
server=$PWD/target/release/glidenfs
python3 -B verify/restart.py "$server"
python3 -B verify/restart.py "$server" --namespace
python3 -B verify/restart.py "$server" --deep
TMPDIR=/dev/shm python3 -B verify/restart.py "$server" --deep --ephemeral
python3 -B verify/restart.py "$server" --edges
python3 -B verify/restart.py "$server" --isolation
python3 -B verify/restart.py "$server" --expiry
python3 -B verify/restart.py "$server" --enrollment
python3 -B verify/restart.py "$server" --unstable
python3 -B verify/unstable.py "$server" --probe target/debug/mount-probe
python3 -B verify/unstable.py "$server" --probe target/debug/mount-probe --disconnect
python3 -B verify/restart_mount.py "$server"
```

The deep test gives the server 32 descriptors and a 128-level tree
with a sibling at each level. It checks the leaf inode, kills the server
and presents the saved handle before walking the tree again. Recovery
must preserve the handle. Ephemeral mode must return STALE for it.
After the second walk, eight client IDs on one connection each OPEN
the leaf for read and write. They must receive distinct state IDs. The
first client must get BAD_STATEID when reading with the second client's
state. Every owner must still read the original bytes and CLOSE its
own state. The driver checks the server's file descriptors through
Linux procfs. It requires one shared read/write descriptor for that
inode until the final CLOSE and none afterward. This exercises lifetime
and isolation for compatible opens, with no concurrent I/O.

For signed wire tests, use the [disposable Kerberos realm](kerberos.md)
with the same release binary. Each server restart creates fresh GSS
contexts for both users and checks refusal on the other user's listener.

```sh
bash verify/kerberos.sh /usr/bin/python3 -B verify/restart.py "$server" --krb5i
for case in --edges --isolation --namespace --expiry --unstable; do
    bash verify/kerberos.sh /usr/bin/python3 -B verify/restart.py "$server" --krb5i "$case"
done
```

## Loss of uncommitted writes

Both tests use a disposable local export. Killing only the NFS process
leaves dirty pages in the host cache. While the process is dead, the test
restores the last synced contents on the same inode and verifies the bytes.
This models loss before COMMIT. It cannot demonstrate actual device failure.

* The [wire client](restart.py) uses AUTH_SYS or krb5i. After reclaim it
  checks that COMMIT reports a new verifier, resends the overwrite with
  FILE_SYNC and verifies the bytes after a second restart.
* The [mounted test](unstable.py) calls fsync once on a locked file.
  A loopback relay waits for two successful 64 KiB UNSTABLE replies and
  holds the first whole-file COMMIT. It keeps the Linux connection open
  and forwards that request unchanged to the replacement server. The
  server must reject the old session. The kernel must reclaim the open
  and lock, retry COMMIT, receive a different verifier, resend both
  ranges and commit them with that verifier. The test checks the RPC
  sequence, the kernel trace, the original inode and every byte before
  unlocking. It uses AUTH_SYS and the fixture kernel's single-fragment
  RPC records.
* With `--disconnect`, the relay discards the first COMMIT and closes
  the connection instead. It waits up to 125 seconds for a new guest
  connection. The kernel trace must show TCP_CLOSE_WAIT and a new
  established connection before BADSESSION. The same write, verifier,
  lock and byte checks apply. Allow time for the QEMU forwarding path
  to propagate the disconnect.

## Linux resend recording

The [build profile](duvet/README.md#recording-a-build) runs both mounted
loss cases with the same retained server and mount probe. Each audit uses
[the independent reader](duvet/commit_resend.py) and pinned pynfs bindings.
Keep the two private directories `resend-hold/` and `resend-disconnect/`
with their sibling `.log` and `.log.stderr` files and the build index.

* `before.wire` and `after.wire` contain single-fragment RPC records with
  TCP record markers. In `observations.json`, C and S name the sending
  endpoint, including for CB_NULL in the reverse direction. H marks the
  withheld COMMIT. R releases those exact bytes in hold mode. Disconnect
  requires a new connection and a guest retransmission. The recorded ports
  belong to the host relay. Check guest TCP events separately.
* Match the kernel trace to the BADSESSION reply by RPC XID and operation
  53 (SEQUENCE). Match the original transmit and any retransmission to
  the same guest RPC task. A separate stale SEQUENCE can precede or
  follow the retry on reconnect. The held request must be released first.
  On this kernel the decimal fileid suffix matches the inode
  and the trace prints the CRC32 of the filehandle. Compare the full opaque
  handle on the wire. Check OPEN and LOCK reclaim, the changed verifier,
  both WRITE payloads and the final successful COMMIT before LOCKU.
* On the same device and inode, compare `baseline` after LOCK and
  `rollback` with the 18-byte synced seed. Compare `dirty` and `synced`
  with the two 64 KiB blocks. The driver kills the original server and
  restores the seed while it is stopped. Dirty and rollback share a relay
  byte boundary. Their order and process death depend on the driver.
  The synced readback follows fsync and precedes unlock.
* After unlock the guest reopens read-only. Each wire READ must occur
  between this OPEN and CLOSE and use the reopened state and filehandle.
  Compare every byte and EOF with the expected image. Match offset,
  requested count and result length against the guest READ completions
  in any order. The guest can check the contents without any wire READ.
  Retain exactly the ranges observed in `resend.json` for each mode.

This describes one kernel, mount and AUTH_SYS traffic pattern. Different
setup or callback traffic can make the check inconclusive. The wire capture shows
which bytes Linux resent. It cannot identify the source of those bytes in
the client cache or establish physical storage loss.

Repeat the decode on the recording host with the same kernel image.

```sh
set -eu
read -r run _ < target/duvet/evidence.current
dir="$PWD/target/duvet/$run"
release=$(uname -r)
image=$(sha256sum "/boot/vmlinuz-$release" | cut -d' ' -f1)
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_resend.py "$dir" "$release" "$image" | cmp - "$dir/resend.json"
```

## Three-instance recording

The [build profile](duvet/README.md#recording-a-build) runs the AUTH_SYS
case against its retained server on ext4. The [reader](duvet/commit_restart.py)
rechecks 23 RPC exchanges. On the second instance, reclaim the OPEN
and lock, then finish reclaim. Before any retransmission, require the
same inode and baseline bytes. XID 14 sends whole-file COMMIT with no
new WRITE. XID 15 reads the baseline through EOF and issues another
COMMIT. Require both verifiers to match each other and differ from
the lost WRITE's verifier. Check the backing file again before XID 16
resends the overwrite with FILE_SYNC. On the third instance, READ must
return the resent bytes through EOF. The reader also rejects 19 changed
inputs including an IO reply, stale verifiers and wrong pre-resend bytes.

Require three distinct write verifiers across the three
starts, including the first and last. In this freshly provisioned fixture
each start consumes one epoch. Decode each eight-byte result in network
order and XOR it with the corresponding start number (1, 2, 3). All must
yield the same mask. Change all verifiers in the second start together
to test this check independently of within-start agreement and uniqueness.
Compare the driver’s observations
of the inode and byte hashes with the WRITE payloads. The driver alone
observes process death and performs the rollback. This cannot establish
lifetime uniqueness or prove that storage lost data.

To reproduce separately, use a new private directory on each attempt.
Keep the recorded build and its pinned bindings together.

```sh
set -eu
umask 077
read -r run _ < target/duvet/evidence.current
dir=$(mktemp -d "$PWD/target/restart-record.XXXXXXXX")
cp -r "target/duvet/$run/server" "target/duvet/$run/xdrdef" "$dir/"
python3 -B verify/restart.py "$dir/server" --unstable --record-unstable "$dir" >"$dir/restart.log"
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_restart.py "$dir" >"$dir/restart.json"
```

## Independent wire client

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
* `--edges` tests premature opens and reads, unknown owners, changed
  verifiers, clients with no prior OPEN, attempts after global completion
  and a second crash during grace. A staging failure during a client's
  first OPEN must leave the previous contents intact on truncate and
  the new name absent on create. Restart must refuse that reclaim.
* `--upgrade-from "$previous"` starts a trusted V1 executable, kills
  it with a live lock, then starts the specified V2 server. It checks
  that the holder recovers and the second client is recorded as a
  participant. Add `--krb5i` inside the realm for the signed variant.
* `--enrollment` times global completion, first OPEN and another OPEN
  from each of 64 new clients on the same export. It records elapsed
  nanoseconds on the caller, excluding setup and the initial lookup.
  Use alternating executable order to compare changes. This sequential
  loopback diagnostic measures registration cost only.
* `--isolation` uses identical client owner names, verifiers and lock
  ranges on two exports. After a crash, one export must resume writes
  while the other waits in grace. Two workers then attempt first OPEN
  together while only the first export has a blocked staging path. Its
  holder must receive IO on WRITE. The second export must install a lock
  and persist a write. After another crash, the verifier checks both
  files directly before restart. Only the successful newcomer may reclaim.
  A start barrier aligns the workers but cannot force a kernel schedule.
* `--expiry` waits 92 seconds, lets another client acquire the file,
  then kills the server again. Only the successor may reclaim.
* `--ephemeral` omits recovery. The restart checks expect a failure in
  this mode. `--identity-only` skips reclamation and cannot qualify it.

## Recovery state exploration

Run the [Stateright model](../crates/glidenfs/src/volume/grace/tests/stateright.rs)
with scratch space for disposable snapshots. Run the separate proof with
Verus `0.2026.11.02.8bf68ee` on PATH and its Rust 1.99.1 toolchain.
The ordinary build uses the workspace Rust pin. Keep the two target
directories separate.

```sh
TMPDIR=/dev/shm cargo test --locked -p glidenfs --lib two_restarts -- --ignored --nocapture
RUSTUP_TOOLCHAIN=1.99.1 CARGO_TARGET_DIR="$PWD/target/verus" \
    cargo verus verify --locked -p glidenfs-kernels
```

The server calls [completion and admit](../crates/kernels/src/grace.rs)
under the recovery book lock. Verus checks their decisions for all
combinations of record, completion, grace and request inputs. The caller
is responsible for finding the right incarnation, holding the lock,
observing live state and publishing the change durably.

Stateright explores both client orders. Each starts absent, enrolled
without state, after a failed first installation, or eligible. Between
boots each stays silent, completes recovery, retires or changes verifier.
Expiry can happen before, between or after those events, or the second
restart can intervene. The test checks 2,048 distinct terminal histories
including all 576 in the previous check. Each history drives the actual
admission, completion, withdrawal, snapshot and reload paths on a fresh
directory. Expected grace and reclaim rights come from client actions.

The test substitutes success or failure at the installation callback
and explicitly advances the deadline. It checks serial orderings across
committed snapshots. It does not check thread interleavings inside an
operation, partial lock reclaims or interrupted disk writes. Run the
real client and crash tests separately.

## Descriptor churn

```sh
TMPDIR=/dev/shm python3 -B verify/restart.py "$server" --churn --ephemeral
python3 -B verify/restart.py "$server" --churn
```

Both commands require success within a single server lifetime. The first
uses temporary storage and the second uses recovery-enabled ext4 under
`target/`. The driver sets a soft limit of 4,096 file descriptors before
launching the server. The hard limit must allow this. It samples the
server's descriptor count via Linux procfs every 512 files. The reported
peak covers those samples only.

Pass one saves 32,768 distinct handles through LOOKUP. Pass two presents
each saved handle through PUTFH and checks its fileid against the inode
recorded before startup. During both passes another client must see the
original byte-range lock and the second export must return its own bytes.

Before each pass ends, the driver checks that the server released the
descriptors for a moved directory, a subdirectory and a file whose only
remaining name is a hard link. It checks their old handles, LOOKUPP, the
file's bytes and the change attributes through GETATTR and READDIR. The
old name now refers to a different file. A separate rename victim must
return STALE. The original lock state must still allow FILE_SYNC, and
each export must reject the other's handle. No lease expiry is needed.
In recovery mode the fixture then kills the server with the lock held,
reclaims OPEN and LOCK and checks that a second client stays excluded
until LOCKU. It checks the moved alias, overwritten victim, neighbor,
three saved walk handles, FILE_SYNC data and changed write verifier
against the restarted server.

## Mounted restart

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

## Losing the NFS server VM

```sh
python3 -B verify/restart_mount.py "$server" --glidefs "$GLIDEFS" --direct --crash-vm
```

This variant requires QEMU stream socket reconnection and dumpe2fs.
Client A locks a file and client B checks exclusion. The controller
records the original boot ID, filesystem UUID, inode and a digest of
the key and client snapshot. A overwrites the file through the held
descriptor and calls fsync. On success the controller kills the NFS
QEMU process and checks exit 137. No sync or unmount is requested in
the server guest before that cut.

The replacement boots the same kernel and initrd against the same NBD
export. Before mounting, it checks the ext4 needs_recovery flag. Before
starting GlideNFS it verifies the synchronized bytes, changed boot ID
and unchanged UUID and recovery artifacts. The flag establishes an
unclean mount. It does not identify which transactions needed replay.
Both client kernels stay up, reconnect and complete the same held-write,
exclusion and handoff checks as in the clean remount test.

GlideFS survives the cut and may drain on NBD disconnect. Use the
[persistent variant](linux/persistent.md#mounted-restart-and-clean-reopen)
to check publication after clean storage shutdown.

## Losing both guests

The [double crash test](linux/persistent.md#losing-both-vms-with-the-cache-disk-intact)
keeps both Linux clients mounted. A extends the file beyond EOF, then
syncs it. The replacement must see the original prefix and appended
marker on ext4 before it starts GlideNFS. After reclaim, A updates
the prefix through the held descriptor and B appends under the lock
after handoff. Each checks the combined file. Linux may resend an
entire page on a later write. Final bytes alone cannot prove what
survived the cut. The early check and the independent cache extraction
with `GLIDENFS_LOCAL_REPLAY=1` avoid relying on those later writes.

## Server contract

The optional `--recovery` flag precedes all other server arguments.
For each trusted private ROOT directory the launcher provisions
`v000/` and a distinct `.glidenfs-key` with 32 random bytes, one link,
owned by the server UID and mode 0600. Provision a second private file
`.glidenfs-epoch` with the same owner, mode and link count. Its initial
contents are the eight ASCII bytes `GNFSNEW1` without a newline.
Create it exclusively when provisioning the identity, before first
startup. Persist both files and their parent directory together.

**Upgrade boundary.** Earlier versions had no epoch record. Recovery
startup now refuses an absent record. Before enabling this format, fence
the old server, settle outstanding writes and provision the initial record
once for a known legacy export. No guarantee covers earlier random draws.
Never recreate an absent record on an initialized export. Treat lost
state as loss of the identity. Never alternate server generations.

The server replaces the initial marker with `GNFSEP02`, an eight-byte
big-endian counter starting at one, an eight-byte snapshot floor (below)
and a 32-byte keyed BLAKE3 tag bound
to the export key and root handle. Only the committed name is authoritative.
Keep it together with the key and client snapshot, including across VM
replacement. A stale `.glidenfs-epoch.tmp` is never used to recover a
counter. A missing or invalid committed record, overflow or failure to
persist a reservation stops startup. `GNFSEP01` records load with
floor zero. The record cannot detect restoration of an older valid copy
or a fresh marker by the trusted launcher.

**Snapshot rollback.** Each client snapshot carries the epoch of the
instance that wrote it. At startup the server requires that stamp to be
at least the floor (the stamp the previous instance loaded) and below
this instance's counter, then raises the floor. Restoring only the
snapshot, or only the counter, is refused at startup with a typed
rollback error naming the stamp, floor and epoch. A missing snapshot
authorizes no reclaim and still starts. This binds the two files to each
other, no more: restoring the whole volume directory (key, counter and
snapshot together) is indistinguishable from the earlier state. Detecting
that needs a monotonic counter outside the volume held by the launcher.
Rolling back an entire volume directory is an operator action out of the
server's reach.

The server manages
`.glidenfs-clients` and its staging file next to the export. Keep the
entire directory together. A missing snapshot authorizes no reclaims.
An invalid snapshot prevents startup. The server reads `GNFSCL01`
records as eligible and writes `GNFSCL03` on the next update (`GNFSCL02`
loads with stamp zero). The record body is followed by the eight-byte
epoch stamp and the tag. Each
32-byte owner and verifier record now carries one additional byte
indicating participation (0) or reclaim eligibility (1). Older builds
cannot load the new format. Never reuse a key for a clone,
rollback or replacement. Fence competing writers before activation.
The advisory lock on the export directory provides only local exclusion.
Do not alternate between ephemeral and recovery servers on the same data.

Mounted tests default to trusted AUTH_SYS clients. The
[signed variants](kerberos.md#two-mounted-clients-across-a-restart)
share one temporary Kerberos machine grant across two Linux kernels.
See [architecture](../ARCHITECTURE.md#restart-on-ext4)
for admission limits and the assumption of honest reclaim requests.
See [measured outcomes](results.md) for build-specific evidence.
