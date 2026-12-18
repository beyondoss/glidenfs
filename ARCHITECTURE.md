# GlideNFS architecture

## Who can access a volume?

A single process accepts repeated groups of `127.0.0.1 PORT ROOT 127.0.0.1`.
Each listener owns a single export rooted at `ROOT/v000`. Use a fresh,
exclusive directory per export. The launcher rejects overlapping canonical
paths. It cannot detect all bind mounts, preexisting hard links or other
aliases. Only a trusted launcher should supply these paths.

The [direct remount test](verify/restart.md#live-glidefs-remount)
allows two fixed addresses on a private guest network. This requires
the guest marker, a single AUTH_SYS export and restart mode. Both
clients are trusted and share the same OS identity.

A connection inherits its listener's export before the first RPC. Sessions,
slot caches, file handles, opens and locks belong to that export. A client
cannot switch volumes with LOOKUP. Each export has its own server identity,
random by default and stable in the opt-in [restart mode](verify/restart.md).

This separates protocol state. In default mode anyone able to reach both listeners can mount
both volumes. The fixture maps every request to the server's OS identity.
AUTH_SYS, source addresses and port numbers alone are insufficient for
production access control. Production needs a trusted client-to-export grant,
revocation and containment. A process compromise could affect every export.

### Kerberos integrity experiment

The separate [local RPCSEC_GSS mode](verify/kerberos.md) requires one
fully qualified Kerberos principal per listener. All exports in that
process use this mode. The acceptor uses the configured service identity,
checks the mechanism, source and target, requires mutual authentication
and integrity, and declines anonymous or delegated credentials. Each
export retains its own bounded context table. The NFS slot cache belongs
to the sole granted identity. Supporting multiple principals on one export
requires binding client and replay state to the translated user.

The [RPC layer](crates/glidenfs/src/rpc/krb5i.rs) verifies the received
header, advances a 64-entry RPC sequence window, verifies the signed
arguments and checks their sequence number. It releases the context lock
before filesystem work. Every reply to an accepted NFS retry receives
fresh protection. Session admission reserves space for the trailing
integrity checksum before executing any mutations. This relies on the
fixed MIC length of the tested MIT Kerberos mechanism.

The [trusted controller](crates/glidenfs/src/server/control.rs) can revoke
an export. A completed RPC record must acquire a permit before admission.
The grant's revoked bit and permit count share one atomic word. A revoke
prevents new permits immediately. Existing calls retain their permits
through reply transmission. Acknowledgment follows permit release and GSS
context cleanup. The last call's lease renewal can finish after that
acknowledgment. Transient NFS state expires on the ordinary lease schedule.
Revocation cannot retract previously transmitted bytes or invalidate
client caches. The server keeps the listener until shutdown.

Only the integrity service is implemented. The launcher, its inherited
pipe, the kernel, MIT GSS and server process are trusted. Traffic contents
are visible. There is no protected callback support, client UID mapping,
grant replacement, production key management or proven tenant containment.
Rust's unsafe-code prohibition covers workspace code. GSS uses native code
through a third-party library.

## Requests and replay

A blocking thread per admitted connection processes one COMPOUND at a time.
Each server invocation accepts at most 256 exports and 512 simultaneous connections,
with at most 256 per export. Each configured export reserves one connection
slot. A short-held mutex accounts for the remaining shared slots on connect
and disconnect. New connections over either limit close without an RPC
reply. Transient OS resource failures during poll, accept or worker spawn
pause that listener for 100 ms. Fatal listener failures and worker panics
still stop the process. A slot reserves neither a descriptor nor OS memory.
256 listeners, their roots, 512 sockets and standard streams alone use
1,027 descriptors. Raise the soft descriptor limit for local scale tests.

The record reader caps bytes and
fragment count, reuses buffers, borrows XDR fields and reads file data into
the reply buffer. The [timings](verify/results.md) cover framing and one
active session. They do not establish that this scheduler scales best.

The TCP connection tracks the sessions it carries with weak references.
A live CREATE_SESSION result, an explicit forechannel bind or a successful
SP4_NONE SEQUENCE associates a session. DESTROY_SESSION requires an
association with its target, including when SEQUENCE names another session.
Closing the stream drops all its associations. A client may reconnect
during the lease. Implicit association is a protocol feature under
SP4_NONE and supplies no proof of client identity.

CREATE_SESSION reserves [replay space](crates/glidenfs/src/session/space.rs)
for the maximum request, cached response and mutex-protected state of every
granted slot. One process has 512 MiB. A server reserves equal export shares
at startup, capped at 64 MiB each. This protects quiet neighbors but leaves
unused capacity idle. A client may get fewer slots or NOSPC. Each slot reuses
one allocation for the request and cached reply. Growth precedes admission
so a failed allocation preserves the old retry result. Retiring slots returns their payload
reservation. Remaining space returns when the final session reference
drops.

Each slot decides whether to run, reject or replay a request. An accepted
sequence enters the running state before executing operations. The server
releases the slot mutex during execution, then records the result before
writing the reply. A COMPOUND stops at the first error. Earlier effects can
remain visible. State and replies are in memory only.

Each client has one [90-second lease](crates/glidenfs/src/session/lease.rs)
across all its sessions. SEQUENCE admission pins it through reply transmission.
Success renews the lease even on a replay or a later operation error. Failed
SEQUENCE attempts do not renew it. Each listener sweeps idle clients and
the request path checks expiry before conflicting operations. Expiry retires
the whole client's sessions, open state and locks. A disconnected client can
return during the lease. A socket's 180-second I/O timeout is separate.

### Callback probes

CREATE_SESSION and BIND_CONN_TO_SESSION can establish a return path on
the client's existing TCP connection. The same worker frames outgoing
CB_NULL and CB_COMPOUND calls and matches replies by direction and XID. One
probe may be pending per session and transport for the current callback
configuration. Old XIDs never confirm a replacement. BACKCHANNEL_CTL
revokes the session's confirmed paths and wakes its workers, including
idle backchannel-only connections. Each participating socket uses at
most one extra eventfd. Without a spare descriptor the worker checks for
updates every 100 ms while idle. A partial incoming record or blocked
socket write can delay delivery. There is no independent probe deadline.

A callback holds only the session's separate callback state while
encoding or validating a probe. It cannot pin replay memory. The worker
releases that state before socket I/O. Destroying a session revokes
all its paths, even if a callback reply is in flight. SEQUENCE samples
path status on both new and replayed requests. CB_PATH_DOWN reports no
confirmed path for the client. CB_PATH_DOWN_SESSION reports loss of the
last backchannel connection or a pending recall without a usable route.
After a credential change a probe can fit even when the queued recall
exceeds the negotiated request size. That session still reports loss.

### Returning slots under pressure

When a new CREATE_SESSION cannot reserve even one slot, its cached
result stays NOSPC. The server asks one eligible session on the same
export to return the upper half of its slots. It picks the largest
potential payload refund. A successful retry of the same CREATE_SESSION
is impossible by design. A fresh serial can use any released budget.

[Callback slot zero](crates/glidenfs/src/session/callback/recall.rs) carries
one CB_SEQUENCE and an idempotent CB_RECALL_SLOT. On disconnect the
server can reissue the same request through another confirmed connection
on that session. A successful CB_SEQUENCE advances its serial even when
the recall itself failed. Rejected RPCs and CB_SEQUENCE errors do not.
A lost cached result on retransmission allows one immediate new call.
Further attempts wait for demand. Successful CB_SEQUENCE renews a live
client's lease after a registry check.

The forechannel reports the reduced target while retaining the original
grant. Both a successful callback and a new low solo SEQUENCE must
arrive in either order. The server remembers a report received while
the callback connection is being replaced. When no upper slot is
running or busy, the server can lower
the enforced limit. Existing high-slot replies remain replayable until
a same-slot successor proves the client received a reduced grant. A
high slot's own next serial can retire it earlier with BADSLOT.
The server releases payload memory only after discarding the upper
buffers. Slot structures remain charged. Limits never grow in place.
A silent client can keep its original reservation while renewing its
lease. There is no forced retirement timer or fairness guarantee.

### Shutdown

The CLI registers SIGTERM and SIGINT with signal-hook. Failure to write
or flush READY stops startup and requests listener shutdown. Diagnostics
are best effort. A stderr write error must not unwind a worker holding a
filesystem lock. A blocked output stream can still delay progress.
Each listener checks
for cancellation during its one-second poll cycle. Scoped threads keep
the process alive while admitted work drains. A weak socket reference
per live connection allows cancelling reads without duplicating file
descriptors. The last stop check after reading the record determines
admission. A started request attempts to finish the reply, including
short writes, before releasing the lease. A blocked syscall can delay
exit. No fixed upper bound or delivery guarantee follows from the idle
shutdown test. After joining its workers each listener drains outstanding
writeback descriptors, continuing past individual errors. A failed sync
during service or shutdown makes the exit unsuccessful. This flushes files
to the mounted filesystem. Draining GlideFS to object storage remains the
storage owner's responsibility.

## Files and locks

The server operates on a mounted filesystem. A separate owner provisions
GlideFS and mounts ext4 once for all clients of a volume. File handles
reference pinned descriptors. READDIR without a requested filehandle and
SECINFO use transient descriptors for name inspection. Component lookup uses Linux openat2 beneath a
directory descriptor with mount traversal disabled. The server opens regular
files through its own live descriptors in /proc/self/fd. Directory changes
take per-directory locks, ordered by handle for rename. Byte-range locks
coordinate clients of this server. External writers bypass those locks.

READDIR returns ordinal cookies. One optional checkpoint per pinned directory
records the change value, cookie, local directory offset and first omitted
name. A continuation first checks the cookie verifier, then checks the
name after seeking. If the checkpoint is missing or unsuitable the server
scans from the start. No directory stream survives the call. Interleaved
walks may displace each other's checkpoints and force repeated scans.
If a page requests filehandles, a new child descriptor becomes a pinned
handle only after the encoded entry fits both page and channel limits.

Unlink and overwrite check the victim's link count while its change counter
is locked. Successful removal of the last name marks the inode detached.
The last open holds the handle live. Client replacement and expiry release
opens and locks without querying storage again. A failed cleanup lock
acquisition during replacement leaves the incumbent state intact.

Under the exclusive-writer assumption, each pinned inode has a generation
seeded from its initial ctime. Successful mutations advance it before sync.
An error during a potentially partial write conservatively invalidates
the previous value. Metadata and generation are sampled together. Multi-inode
changes lock generations in handle order after namespace and state locks.
The same object appears at most once in that lock set. READDIR uses this
generation for known children even when filehandles were not requested.
Unpinned entries use the initial ctime seed. The counters are volatile.

OPEN stages a new file with Linux O_TMPFILE. On exclusive creation, a
private extended attribute stores the verifier and applied attribute mask
on that inode. After file sync, linkat publishes the name and the server
syncs its parent directory. This requires an exclusive writable filesystem
supporting anonymous temporary files, hard links, user extended attributes
and directory fsync. The server assumes sole control of the backing tree
and does not expose the verifier attribute over NFS. A retry on an inode
whose permissions prevent reading the attribute can still fail. Verify
[filesystem and cache recovery](verify/linux/persistent.md) separately.

## Anonymous I/O and share reservations

Anonymous READ, WRITE and size SETATTR have no OPEN granting access.
GlideNFS also checks the all-ones READ stateid against denials. A reader
guard on the pinned inode spans the share check, reopen and I/O. Hard
links use the same inode. A conflicting reservation returns LOCKED.
An existing-file OPEN adding a deny or requesting truncation needs
exclusive access to that guard. If busy, it returns DELAY before
mutation so it can release its parent directory lock. Even compatible
requests can see DELAY and sustained contention can require repeated
retries. Normal stateful reads and writes skip this guard. Downgrade,
close and lease expiry only remove rights or relax denials.

Acquire the inode guard before the export's open table. An anonymous
request releases the table before reopening the inode. See the
[blocked write test](verify/README.md#anonymous-io) and
[RFC 8881 §9.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-9.1).

## Writeback and COMMIT

[Linux tracks writeback errors per open file description](https://docs.kernel.org/filesystems/vfs.html#handling-errors-during-writeback).
A descriptor opened only at COMMIT can miss a prior failure that another
description has already reported. A duplicated descriptor shares its error
cursor. Before the first nonempty UNSTABLE write, [writeback](crates/glidenfs/src/volume/writeback.rs)
opens one independent descriptor on the pinned inode. It survives hard links,
renames, CLOSE and lease expiry. Writes and syncs on that inode serialize.
COMMIT flushes the entire file, including metadata. Stable requests get
FILE_SYNC. A positive short write reports its actual byte count.

A process can retain 1,024 such descriptors, at most 128 per export.
If a permit or separate descriptor is unavailable, the writer flushes
synchronously before reporting FILE_SYNC. A client that never commits
can hold permits until another sync or shutdown. This can slow other
writers. Before unlink, overwrite or size changes the server drains the
affected inode. Writes to a detached inode always use synchronous storage.

A failed sync marks this export failed for the rest of its lifetime.
Fresh OPEN, READ, WRITE, COMMIT and namespace mutations fail with IO.
State cleanup and exact cached replies remain possible. This fence does
not cancel concurrent operations already executing on other inodes.
Other exports keep their own failure state and verifier. The failure flag
is volatile. Stop the old writer and independently validate storage before
restarting. A new verifier signals a new instance and does not establish
that cached data matches durable data.

## Restart on ext4

The [recovery index](crates/glidenfs/src/volume/recovery.rs) reads an
explicitly provisioned 32-byte key outside the NFS namespace. A keyed
BLAKE3 digest of the native Linux handle type, bytes and birth time gives
a 16-byte object ID. The server uses the safe Rust interface to
[name_to_handle_at](https://docs.rs/name-to-handle-at/0.1.0/name_to_handle_at/).
It never passes client handles to the kernel for reopening. Separate
domains give the pseudoroot and EXCHANGE_ID owner their stable IDs.
The write verifier and transient client and session IDs are fresh.

At startup, walk the tree under exclusive control. Retain one parent
ID, byte name and inode per distinct object. Cold PUTFH descends from
the nearest pinned ancestor. It rechecks each child ID before publication
and serializes with directory mutations. Renaming a directory pins it,
so descendants remain reachable through the moved ancestor. Lookup of an
already pinned ID requires no walk. The index costs a full scan at startup.
It allows at most 131,072 child objects per export and divides a budget
of 1,048,576 across the invocation. Changing the export count can change
admission. Directories must remain readable and searchable by the fixture
owner. The service still reports volatile handles.

The [grace logic](crates/glidenfs/src/volume/grace.rs) follows
[RFC 8881 §8.4.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.4).
Before a first normal OPEN can grant state, the export records the client
owner digest and verifier in a [snapshot](crates/glidenfs/src/volume/snapshot.rs).
The authentication mode, principal, service and root bind the snapshot
to its intended export. Changes use file sync, atomic rename and directory
sync. A failed update stops new grants. Confirmation of a replacement,
expiry and client destruction withdraw old eligibility before state release.

After restart, only listed client incarnations may reclaim. The server
trusts their description of previous opens and byte ranges and rechecks
current permissions and conflicts. The grace mutex covers each reclaim
through publication. Ordinary opens, lock requests, reads, writes and
conflicting namespace changes wait for global RECLAIM_COMPLETE from all
eligible clients or the 90-second deadline. Before ending grace at the
deadline the server persists withdrawal of incomplete clients. Another
crash during grace can still recover the previous set if competing
access has not resumed. The snapshot records clients, not specific
grants. This assumption needs review before accepting untrusted clients.

## Limits of this implementation

- Test fixtures use one effective identity. POSIX permission translation,
  delegation, complete callback error handling, restart recovery and complete operation
  and error coverage remain unfinished.
- Live handles and open state each have a per-export limit of 16,384. Most
  handles remain pinned for the export lifetime. Eviction of linked objects is missing. Open conflict checks scan the export's opens.
- Namespace changes can hold directory locks over I/O. Open upgrades and
  truncation, downgrade and create publication can hold the per-export
  open table lock during I/O. There is no cross-export
  table lock. Slow-storage and overload behavior need multi-client measurements.
- Each export has at most 256 sessions with at most 16 slots each. The replay
  reservation covers retained payloads and slot state only. Allocator
  overhead, connection buffers, stacks, client records, CREATE_SESSION
  results and filesystem state still need separate resource budgets.
- The [delayed writeback test](verify/linux/README.md#delayed-writeback)
  uses disposable ext4 images. Successful calls and matching readback do not establish end-to-end crash
  durability on the underlying block store. Exclusive creation across
  restart and all lock/recovery interleavings remain unverified.

## What would qualify a release?

Use the same identified release executable and storage configuration throughout.
The trusted loopback fixture cannot qualify. Keep raw results and count every
timeout, skip and client error. Any missing required environment leaves that
claim open.

* **Protocol.** Resolve every mandatory and advertised behavior in the
  [protocol review](verify/protocol.md). Check all applicable [pynfs cases](verify/suite.md),
  Linux clients and independent storage witnesses. Explain every difference
  from Linux with the standard. Exercise the real state transitions under
  concurrency, retry, churn, resource exhaustion, expiry and restart.
* **Isolation.** Assume mutually untrusted clients on the same machine and
  network. Authenticate each principal, authorize each export, enforce actual
  permissions, and demonstrate revocation on live connections. Bound work,
  memory and descriptors per tenant and globally. Verify containment when
  one volume stalls, fails or saturates its quota. Resolve material findings
  from an independent security review of the release path.
* **Persistence.** Verify acknowledged file contents and namespace changes
  after abrupt loss of the server, the storage process and the host. Include
  stable writes, COMMIT, writeback errors, lease recovery, shutdown and upgrade.
  Fence the old writer before recovery. Preserve the original GlideFS cache and
  write-ahead log until a successful drain. [A fresh cache can return old data
  after a crash](verify/linux/persistent.md).
* **Performance.** Compare with tuned Linux nfsd using the same client hosts,
  CPU and memory budgets, network, authentication, persistent GlideFS path and
  durability. Test one session, 64 sessions across 4 volumes, and 256 across
  256. Include cold and warm reads, small-file metadata, stable writes, mixed
  concurrent agents, shared-file contention and a saturated neighbor. Measure
  maximum sustained goodput separately from latency at equal offered rates.
  Capture scheduled arrival to completion, p50/p95/p99, CPU, peak memory,
  descriptors, per-tenant progress, errors and recovery time.

For each workload, preselect equal offered rates from an independent baseline
sweep. Randomize paired run order. Use independent run pairs as sampling units
and report paired 95% confidence intervals. Require the throughput ratio
(GlideNFS/Linux) lower bound to reach 1 and the equal-load p99 ratio upper
bound to stay at or below 1. Require no unexpected errors, lost acknowledged
operations, resource growth beyond budget or tenant starvation. A wide
interval spanning the threshold is inconclusive. Local guest timings are
diagnostic only.
