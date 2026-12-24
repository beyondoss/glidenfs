# NFSv4.1 verification loop

[Current milestone and restart point](protocol.md#current-milestone--account-for-every-rfc-rule)

See [Proving an NFS decision](methodology.md) for the two checks connecting
the standard, the model and the production server.
Run `mise run verify:requirements` for the [Duvet source audit](duvet/README.md).
This enables the [automatic worklist](duvet/README.md#automatic-worklist)
on each local `mise run check`. Start with `target/duvet/worklist.md` for
source gaps, [protocol.md](protocol.md) for behavioral gaps and
[results.md](results.md) for historical runs.
Run `mise run verify:evidence` for a [new build and evidence record](duvet/README.md#recording-a-build).
The next worklist refresh rechecks the selected files and source identity.

For the optional authenticated listener, run the separate
[Kerberos integrity and revocation test](kerberos.md#signed-nfsv41-operations)
and [Linux kernel mount](kerberos.md#linux-kernel-mount).
The default Linux comparison below uses the trusted AUTH_SYS fixture.
The [restart checks](restart.md) keep real clients mounted across a
server crash and independently check file handles and lock recovery.

The question this loop answers is whether one executable matched a fresh Linux nfsd on **these operations, data and client observations**. A pass cannot guarantee all possible behavior. The protocol authority is [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881.html). A Linux profile difference can be a valid implementation choice. A Linux behavior that conflicts with the RFC needs investigation before copying it.

## Errata

The RFC Editor's list changes on other people's schedule. The landing check
therefore reads [duvet/errata.json](duvet/errata.json), the reviewed reports of
RFC 5661, 5662, 8178, 8434 and 8881, pinned by the hash in
[duvet/errata.py](duvet/errata.py). `python3 -B verify/duvet/audit.py
--refresh`, for the nightly main gate, compares that file with the live list and
fails naming each report that was added, removed or changed.

Whoever lands the gate's fix reviews it, and a second person (the lead) approves
the new hash. Read every changed field of every named report. A newly verified
RFC 8881 report changes the text rows quote: find the rules it touches, move
the byte offsets that follow it, and re-pin the inventory and links in
[duvet/audit.py](duvet/audit.py) only after each quote is the same as before but
for the report. A report that is not verified does not bind. Then replace the
file with the live rows and pin its hash.

## Real-client filesystem suites

`verify/fstests.sh` runs xfstests and Connectathon from a Linux client against a running GlideNFS or Linux nfsd (two exports) and `verify/fstests-diff.py` lists the tests whose verdicts differ. Setup, revisions and the latest table are in [results.md](results.md#real-client-filesystem-suites-xfstests-and-connectathon-at-18371d6).

## Run locally

Use a trusted Linux development machine and run unprivileged from the workspace root. Read the [KVM prerequisites](linux/README.md) and [one-time upstream client setup](suite.md). Review mise.toml before trusting it with `mise trust` if Mise prompts. The regular `mise run check` stays offline with an installed toolchain and does not launch guests.

```sh
mise run verify:control
CANDIDATE=target/release/glidenfs mise run verify
```

The first task calibrates the tests without any server under development. The second requires a candidate and runs a private copy through each stage, stopping at the first unexpected failure. Both require the pinned pynfs sources. A missing input, incomplete run, timeout or failed Linux control cannot yield a candidate match. Read the individual verdicts even after a successful exit. The [Linux change collision](protocol.md#hard-links-and-file-identity), [replacement errors](protocol.md#renaming-directories) and [undefined mode bits](protocol.md#mode-updates-on-pinned-inodes) produce REFERENCE FAILURE verdicts and allow the candidate checks to continue. They earn no agreement credit.

The [special-file checks](protocol.md#mode-updates-on-pinned-inodes)
can flush the filesystem containing `target/verification`. Use disposable
storage. For an additional run of the operation sequence on two separate
ext4 guests, use the command below. The guests witness the seeded tree
before and after the sequence. The host run also checks intermediate
candidate inodes and exercises the delegation and lock witnesses.

```sh
CANDIDATE="$PWD/target/release/glidenfs" cargo test --locked -p glidenfs-verify \
  --bin glidenfs-verify live_ext4_operations -- --ignored --nocapture
```

Use `live_ext4_orders` in the same command for the
[generated two-client schedules](protocol.md#two-client-exclusive-open-schedules).
The ordinary tests check the Stateright model and its coverage. Only the
opt-in test runs the schedules on both servers. In each guest's manifest,
`creator` and `observer` are the last completed RPC numbers for each step,
counting from one in `creator.wire` and `observer.wire`. The guest's
`stdout` contains the independent `OBSERVED EXCLUSIVE` stat records.

For the [ownership and sticky directory cases](protocol.md#file-ownership-and-sticky-directories),
use `live_ext4_owners` in the same command. Both guests use a single
effective caller. Inspect the Linux CREATE and OPEN reference failures
even when the test succeeds.

The candidate must be a trusted, self-contained local executable. It runs with the developer's permissions and must accept `BIN 127.0.0.1 PORT VOLUME_ROOT 127.0.0.1`, serve the supplied directory as the export tree with `v000` beneath it, print and flush a line containing only `READY` after binding, and stay in the foreground until SIGTERM. Use a test adapter when the production CLI differs. Each launch gets a fresh directory and port. Use the same effective UID/GID mapping as the [reference](linux/README.md) for the test files. Never point a test at a production volume. The isolation stage supplies two such argument groups to one process. The fixture tests separation after listener selection. It does not authenticate tenants.

For the short edit and rerun cycle, run the affected stage directly. The default verifier build has no external Rust dependencies. The optional signed load client uses libgssapi. Only the last command below uses the external Python client.

```sh
cargo build --locked -p glidenfs-verify --target-dir target
v=target/debug/glidenfs-verify
"$v" coverage
"$v" control
"$v" rpc "$CANDIDATE"
"$v" conformance "$CANDIDATE"
"$v" check "$CANDIDATE" 4
"$v" isolate "$CANDIDATE"
"$v" mounted "$CANDIDATE"
PATH="$PWD/target/pynfs-env/bin:$PATH" bash verify/pynfs.sh --extended "${PYNFS:-target/pynfs-src}" "$CANDIDATE"
```

The conformance profile sends live VERIFY and NVERIFY requests, checks
that an error stops the compound, and validates filehandle preservation.
The [conditional update cases](protocol.md#conditional-updates-within-a-compound)
record the original calls in `conformance.wire` and the second client's
intervening updates in `guard-observer.wire`. The same captures contain
[COMMIT](protocol.md#commit-obligations) across two sessions, including
ranges followed by GETFH and cached retries. The last two writer calls put
COMMIT first without SEQUENCE, alone and then followed by GETFH.
Each must return exactly one result, OP_NOT_IN_SESSION at COMMIT.
Neither call has a slot to replay.
The earlier range fixture needs an
UNSTABLE4 response. Stronger stability is legal and leaves that path untested.
Inspect the Linux
[masked mode errors](protocol.md#masked-mode-errors) even when the
GlideNFS checks pass.
It also checks OPEN upgrades, OPEN_DOWNGRADE and TEST_STATEID before and
after CLOSE. [Exclusive creation](protocol.md#exclusive-creation) checks
the applied attributes against file metadata after creation, retry and
write. The guest emits `OBSERVED EXCLUSIVE` lines from stat. Inspect
the Linux reference failures for unknown attributes and initial size.
For [permission changes](protocol.md#permission-changes-during-exclusive-creation),
compare the creator in `conformance.wire` with the second client's
chmod, metadata and ACCESS results in `guard-observer.wire`.
For 32 rapid same-size overwrites the
verifier checks bytes, distinct GETATTR change values and a matching
READDIR value without requesting filehandles.

The same command checks [ten unsupported optional operations](protocol.md#optional-operation-refusals)
and each fixture's role, layout attributes and named attribute support.
The manifest records the Linux and candidate results separately.
It also sends the five operations prohibited in v4.1 and checks
[filehandle and security discovery](protocol.md#namespace-and-security-discovery)
across the exported filesystem boundary. The verdict identifies
different roles, operation statuses and Linux responses outside the RFC
error table.

In two separate RENAME trials a second client observes the namespace
transition. The sender closes its connection without reading the reply,
then resends with a new RPC XID on a fresh connection, keeping the slot,
sequence and operation arguments. The verifier accepts a bounded wait on
a SEQUENCE-only DELAY. Two retries must return matching cached results and
leave the directory unchanged. The first trial requires success. In the
second, GETATTR after the rename exceeds the negotiated 192-byte cache.
RENAME must succeed, GETATTR must return REP_TOO_BIG_TO_CACHE and the
following GETFH must stay unexecuted. The initial unanswered request is
in the manifest. The wire capture records completed RPC pairs. The local Mise tasks select all
114 cases in the extended profile. Run the [tree, lease, reboot, callback, binding
and error profiles](suite.md) separately. See the [protocol review](protocol.md)
for outstanding work.

## What has to agree

| Layer | Failure conditions include |
| --- | --- |
| Linux calibration | Two fresh nfsd guests disagree on the wire profile, the checker accepts a duplicate capture, or any of eight offline alterations escapes detection |
| RPC procedures | Unexpected reply to NULL, fragmented tagged COMPOUND, an unsupported minor version or empty COMPOUND |
| Multiplexing | Two listeners alias backing data or accept each other's sessions, file handles or state IDs, or SIGTERM fails to exit successfully within five seconds with a partial request and an idle connection |
| Scripted RPC | Wrong XID, result order, error, missing stop on LOOKUP failure, inconsistent handle or state ID, changed replay payload, wrong READ bytes, downgraded write stability, changed COMMIT verifier, or different compared fields |
| Filesystem | Unexpected entry, type, link count, length or SHA-256 in the test directory before and after the script, after each COMMIT and after closing each newly created file before removal |
| Real clients | Two separate Linux kernels fail an ordered syscall assertion, disagree with the reference's first lookup outcome after rename, miss the convergence deadline or fail to unmount |
| [pynfs](suite.md) | Missing, changed or unsuccessful case, wrong upstream inputs, incomplete diagnostics or failed cleanup |

The wire comparison reports one intentional capability difference. Linux
advertises pNFS metadata service and referrals (0x20001), while GlideNFS
advertises a non-pNFS server (0x10000). These are distinct roles defined by
[RFC 8881 §18.35.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.3).
Only that exact pair is accepted as a capability difference.
On a cached replay in the same profile, Linux returns zero SEQUENCE flags.
The scripted client binds no backchannel, so the server must keep CB_PATH_DOWN set
per [§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3).
The comparison reports these replay differences and rejects a missing flag
on the fixture. The exact byte comparison still reports a mismatch.

The client offers 1 MiB requests and replies. Linux grants 69,632 bytes and
GlideNFS grants the offer (its limit is 1 MiB + 4 KiB,
[§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)). Only
exactly those two grants are accepted, and an accepted candidate capture altered
to Linux's size is rejected.

The scripted client uses one TCP connection, AUTH_SYS, one session and slot zero. It starts from a 31-byte marker and a 1 MiB zero file. Each iteration exercises lookup hit and miss, OPEN, two 4 KiB writes to existing data with an intervening COMMIT, 4 KiB and 64 KiB reads, and creating, writing, reading, closing and removing another file. It repeats five requests with a new RPC XID but the same slot and sequence. The default four iterations produce 87 RPC pairs, including 20 repeats. The optional count ranges from 1 to 256. Increasing it changes offsets and names, without expanding protocol coverage.

Each server supplies its own opaque values. The client binds later requests to that server's results. It checks relationships such as handle reuse for the same file, state transitions, write verifier continuity and directory change continuity. It compares observations including lengths, flags, channel limits, returned attribute masks, write stability and change indicators. It does not require independent servers to allocate the same opaque IDs or return identical implementation strings and timestamps. On replay it validates the RPC and SEQUENCE results independently, records slot limits and flags, and requires the rest of the cached operation results to match byte for byte. See [RFC 8881 section 2.10.6.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.1).

The mounted scenario runs twice with fresh fixtures. It covers exclusive creation, lock conflict and release across clients, replacement under lock, close and reopen visibility, an open descriptor across rename, hard link identity, symbolic link resolution, enumeration and removal. The two [cache settings](linux/README.md) distinguish forced lookups from ordinary cached behavior. The elapsed time is diagnostic.

For [timestamps](protocol.md#setting-timestamps), B creates and syncs a
file and A opens it before B calls `File::set_times`. This forces the
server to deal with any conflicting write delegation first. B checks
both timestamps, then A reopens and checks them to nanosecond precision
before reading the contents. See the [run log](results.md) for an
earlier observation with an outstanding Linux write delegation.

## UTF-8 tags and byte-preserving names

Run the independent Rust probe on disposable KVM guests with a trusted candidate.

```sh
CANDIDATE="$PWD/target/release/glidenfs" TMPDIR=/dev/shm \
  cargo test --locked -p glidenfs-verify --bin glidenfs-verify \
  fixture::utf8::live_utf8_vectors -- --ignored --exact --nocapture
```

The probe sends all 24 [pinned byte sequences](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/environment.py#L334)
as COMPOUND tags. The Linux control expects OK for all 24. The candidate
must accept the well-formed U+FFFE and reject the 23 malformed tags with
INVAL. Both must echo the exact bytes and return MINOR_VERS_MISMATCH
for minor version 99. Empty calls and tag or version errors must have no
operation results. A tagged RENAME checks for side effects. After rejection,
LOOKUP must reuse the sequence ID successfully and find the original file
under its original name alone.

Separately, both ext4 guests must preserve those same bytes as names.
A missing RENAME source must yield NOENT. Renaming a file to each byte
sequence and back must preserve GETFH identity and remove the old name.
The probe repeats the missing source and round trip on the directory
itself. Each time, LOOKUP must still resolve the correct handle and
READDIR must list exactly one name with the expected bytes. Independently,
the guest reports the hex name after matching its device and inode with
the working directory pinned at boot. Trailing spaces must survive.
The verifier checks the backing tree before and after the run. Each guest's
manifest and wire capture stay in the printed private directory. These
observations are separate from the [pynfs results](suite.md).

## Callback probes

Use a trusted local release executable in `CANDIDATE`. The first test
uses six TCP connections to the candidate. The next two commands each
start Linux and the candidate and require both sides to pass.

```sh
cargo test --release --locked -p glidenfs-verify live_backchannel -- --ignored --nocapture
bash verify/pynfs.sh --callbacks target/pynfs-src "$CANDIDATE"
bash verify/pynfs.sh --binding target/pynfs-src "$CANDIDATE"
```

The [wire client](../crates/verify/src/wire/backchannel.rs) inspects
CB_NULL, uses the same XID for a simultaneous forechannel request, and
checks a cached reply before and after confirmation. It requires stale
replies and PROG_UNAVAIL to leave the path down. It changes the program
and credential, wakes an idle backchannel from a different connection,
and checks disconnects and rebinding across sibling sessions and an
independent client. The [pynfs profiles](suite.md) check callback
program, version and connection association separately. A successful
CB_NULL does not exercise CB_SEQUENCE or establish replay safety for
CB_COMPOUND.

### Returning slots under pressure

```sh
cargo test --release --locked -p glidenfs-verify live_slot_recall -- --ignored --nocapture
TMPDIR=/dev/shm cargo test --release --locked -p glidenfs-verify live_mounted_slot_recall -- --ignored --nocapture
```

Both tests require a trusted release executable in `CANDIDATE`.
They reserve large forechannel slots on the same export until a fresh
CREATE_SESSION fails with NOSPC. Only one session has a backchannel.
The [wire client](../crates/verify/src/wire/backchannel/recall.rs)
checks the callback program, version, security, CB_SEQUENCE arguments,
session and CB_RECALL_SLOT target. It closes the first connection
without replying, sends the only solo slot report on a surviving
forechannel, then binds a replacement and requires the same callback
body. A cached high-slot RECLAIM_COMPLETE must replay through the
first lower grant. A fresh CREATE_SESSION must still fail. A successor
on the same low slot then permits retirement. The old high slot must
return BADSLOT and the cached NOSPC must replay. A new serial receives
eight slots. A second reduction tests CB_SEQUENCE DELAY before returning
four more. A third tests RPC rejection, loss of another reply and
RETRY_UNCACHED_REP. The client requires a new callback serial before
returning the last two slots. See [RFC 8881 §2.10.6.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1).

The [mounted client](linux/recall-client) uses a separate Linux kernel.
It requires KVM, tracefs and the nfs4_cb_sequence and nfs4_sequence_done
tracepoints **inside the disposable guest**. The verifier checks the
session trace, a synced overwrite on disk, the fresh eight-slot grant
and clean unmount. These checks distinguish the server's resource
policy from Linux's handling of the callback. Neither assumes Linux
nfsd uses the same memory budget or recall policy.

## SQLite across two mounts

Use two disposable Linux client kernels with NFSv4.1 and remote byte-range
locking. Install the SQLite CLI (3.46.1 tested, ordered aggregates required)
alongside the [guest prerequisites](linux/README.md). The tests use
SQLite's normal Unix VFS, DELETE rollback journals and FULL synchronous
writes. [SQLite permits one active write transaction](https://sqlite.org/lang_transaction.html).
Sharing a database between hosts depends on lock coherence, cache
visibility and sync ordering. [SQLite warns about network filesystems](https://sqlite.org/useovernet.html).
[Ordinary WAL mode](https://sqlite.org/wal.html) requires shared memory
and is outside this test.

```sh
cargo build --locked --release -p glidenfs --features fixture
export CANDIDATE=$PWD/target/release/glidenfs TMPDIR=/dev/shm
cargo test --locked --release -p glidenfs-verify live_sqlite_writers -- --ignored --nocapture
# First configure GLIDEFS, MINIO and the matching fixture options described below.
# For a dedicated disk and a whole storage guest crash, export GLIDENFS_STORAGE_VM=1.
cargo test --locked --release -p glidenfs-verify live_sqlite_recovery -- --ignored --nocapture
cargo test --locked --release -p glidenfs-verify live_sqlite_persistent_takeover -- --ignored --nocapture
cargo test --locked --release -p glidenfs-verify live_sqlite_spill_cut -- --ignored --nocapture
```

### Writer death during a transaction

```sh
# Optional GLIDENFS_SQLITE_TRACE=1 needs strace on the host.
GLIDENFS_SQLITE_TRACE=1 cargo test --locked --release -p glidenfs-verify live_sqlite_hot_journal -- --ignored --nocapture
```

This test deliberately keeps the ordinary mount in the comparison.
A [failed recovery](results.md) makes the command exit unsuccessfully.
Inspect the printed private directory's `verdict`, each server's
`manifest` and `stderr`, and the two clients' `stdout` and `stderr`.
The profiles use default caching, `lookupcache=positive`,
`lookupcache=none`, and `lookupcache=none,actimeo=0`. Each guest
checks its effective mount options.

A commits the seed and B reads it. A then writes step 99 in a separate
transaction and creates a 256 KiB scratch payload with a five-page cache
and [cache spill](https://sqlite.org/pragma.html#pragma_cache_spill) enabled.
A separate process runs `sync -d agents.db` to force NFS data out while
SQLite is still waiting for its next input. B's BEGIN must return BUSY.
A [raw server check](linux/sqlite-raw) requires a larger database, an
overwritten original page and a rollback journal header with room for
its records. It checks again after SIGKILL of A's SQLite process and
exit status 137. Neither client kernel nor the server is restarted.

B opens read/write to allow [hot-journal recovery](https://sqlite.org/lockingv3.html#hot_journals).
Its integrity check and complete ledger must match the original seed.
Before any subsequent transaction the server requires byte-for-byte
restoration and no journal. B must then commit. The server checks again that the
database changed and the journal is absent, before A inspects the
directory. Both clients and the server must agree on exactly A's original row and B's new row.
The diagnostic trace records B's actual SQLite file operations during
recovery. No diagnostic lookup probes the journal on B beforehand.

The persistent takeover test repeats this sequence on ext4 backed by a
GlideFS NBD volume using `lookupcache=none`. The two clients stay mounted
through the storage cut. After both clients close SQLite following the
final scans, the controller kills GlideFS and checks guest liveness.
Recovery retains the local GlideFS cache and WAL. A new guest replays
ext4 and requires the two acknowledged rows, counter 2, integrity,
no scratch table, no journal or WAL sidecars and unchanged seed files.
This cut happens after readback. The separate competing-writer test
cuts before either client closes the database.

### Storage death during a transaction

`live_sqlite_spill_cut` repeats the same seed and spill with
`lookupcache=none`. After B confirms lock contention, the server
witness must see dirty original pages and a rollback journal. The test
kills GlideFS and checks A's database and journal descriptors in procfs.
The only receipt allowed is A's first commit. Both clients and the NFS
server are discarded before storage restarts.

The isolated [recovery guest](linux/replay-init) opens a copy after
ext4 recovery. Before SQLite runs, it checks the spilled database
and the first journal segment through its declared page records.
Their SHA-256 digests must match the server's pre-cut observations.
SQLite then opens read/write to recover. The database must match the
seed digest and pass a fresh read-only scan with exactly A's committed
row, a counter of one, no scratch table and no journal or WAL sidecars.
Other recovery modes reject a journal before opening SQLite. This test
keeps the local GlideFS cache and WAL and exercises local rollback.
It cannot establish takeover by a surviving mounted NFS client.

### Competing batches and storage death

The [controller](../crates/verify/src/fixture/sqlite.rs) requires client A
to update a counter inside BEGIN IMMEDIATE. While A holds the reservation,
B must read the old value and get SQLite error 5 (BUSY) on its own BEGIN.
After A commits, B must see the new value. The controller releases both
[writers](linux/sqlite-client) before waiting for either. Each attempts
16 more transactions with a ten-second busy timeout. Each increments
the same counter and appends its writer, step and new value to a ledger.
The clients publish receipts only after their entire batches commit.
Each client's `stderr` captures statement times from SQLite's
`.trace stderr --profile`. Inspect both logs even on a controller timeout.
The controller requires every step once, increasing in each client,
with the combined counter values exactly 1 through 33.

* The live test uses fresh ext4 images and runs with defaults,
  `lookupcache=none` and `lookupcache=none,actimeo=0` separately.
  Both clients and the server after both clean
  unmounts must report the exact ledger, counter and a clean
  [integrity check](linux/sqlite-scan).
* The recovery test uses normal caching and the
  [persistent GlideFS fixture](linux/persistent.md#repeating-with-glidefs-revision-457387d7).
  Both SQLite processes wait on local FIFOs after their last commits.
  Kill GlideFS before any scan, close or unmount. Check that both client
  guests and the server stayed alive through the cut. After storage
  death, check each SQLite PID and its open database descriptor using
  the client's local procfs. Retain the cache
  and WAL, replay ext4 in a new guest, check for residual journal files
  before opening SQLite read-only, compare the complete ledger and seed
  files, and require the existing filesystem and shutdown checks.

Treat missing receipts, timeouts and failed controls as failures. These
checks do not cover a lost lease, a network partition, a hot journal
mid-transaction, loss of the storage host or other VFS configurations.

To locate delays, add `GLIDENFS_TRACE_WRITERS=1` to the persistent
`live_sqlite_recovery` command. The client images need host strace
and guest virtio console support. Keep the private directory printed
by the verifier and run

```sh
python3 -B verify/linux/sqlite-profile.py "$TRIAL"
```

This reports each writer's syscall times, including failed lock attempts,
retry sleeps and journal and database syncs. It also pairs QEMU NBD
requests and replies by cookie, using host log arrival times. Those
intervals include setup and logging delays. Unanswered requests at the
cut are counted separately. Guest and host clocks are independent.
Tracing changes scheduling. Use the untraced run for performance work
and the verifier's verdict for recovery.

For a separate PID reuse control add `GLIDENFS_STORAGE_VM=1` and
`GLIDENFS_STALE_WAL_PID=1` to the recovery command. After ext4 journal
replay, the disposable guest replaces the PID hint in `fixture.wal.lock`
with that of an unrelated sleep process. The original disk snapshot
remains untouched. Compare the two WAL hashes in `replay/serial.log`.
The guest must serve the volume while that process is alive. The
verifier records the injection in its verdict. Always run an unmodified
recovery separately.

## Local multiplexing exercise

`load` accepts an executable, a session count, a volume count, an aggregate
cycle rate per second and the number of cycles per session. For example,
these short runs check placement and payloads.

```sh
ulimit -Sn 4096
v=target/release/glidenfs-verify
bin=target/release/glidenfs
"$v" load "$bin" 64 4 64 4
"$v" load "$bin" 256 256 256 4
"$v" load "$bin" 64 4 64 4 --recovery
"$v" load "$bin" 256 256 256 4 --recovery
```

The optional `--recovery` uses fresh private keys, the server's
recovery path and the same workload. Run it on disposable ext4 as for the
[restart tests](restart.md). Each export must end with an empty V2 client
snapshot and no staging file after all clients have been destroyed. The
verifier checks the header and length. The independent restart tests
cover actual reload. The `session_setup_ns` line measures wall time
from launching client threads through the last session's verified warmup.
It excludes key generation, server startup and TCP connects. Scheduled
latencies exclude each worker's setup and teardown. A worker starts
teardown after its last cycle, which can overlap other workers' samples.

The test starts one disposable process, with one listener per volume and
one TCP connection and one outstanding slot per session. Sessions use
separate 64 KiB extents within each volume's 1 MiB file. A warmup writes
session-specific data. Each scheduled cycle includes two LOOKUPs, one
4 KiB read, an unstable 4 KiB write, COMMIT and a verified 64 KiB read.
The harness checks the final backing file of every volume against the
client model. The runner sends SIGINT after these checks and requires exit status zero within five seconds. An error, unissued cycle, mismatch or failed shutdown fails the run.

`measurements` includes queueing in scheduled-arrival latency. Each
`stage=` row reports attempted calls, failures, total and maximum time
inside one step of measured cycles. These client-side durations include
RPC, scheduling and verification. WRITE includes payload generation and
updating the expected image. Concurrent durations overlap. Warmup and
unissued calls are excluded. The process
statistics in `manifest` include setup and teardown of client sessions.
The manifest records server and client CPU ticks separately, along with
the clock rate, authentication mode and both executable digests. Client
ticks also include the work of reporting metrics. Late cycles finish
outside the offered window. A worker still running cycles more than ten
seconds beyond the window fails the trial. The filesystem is the one
under the working directory's `target/`. The client shares its host with
the server. These runs give no matched nfsd comparison, persistent GlideFS
result or evidence of production tenant authentication.

For an active-client check across two 90-second lease intervals, use
`"$v" load "$bin" 64 4 640 2100` and `"$v" load "$bin" 256 256 256 210`.
Each lasts 210 seconds. The [shared-volume recovery trials](linux/persistent.md#shared-volume-recovery)
use one persistent volume and a separate recovery guest.

### Signed multiplexing

Add `--krb5i` last to run the same schedule with one independent
Kerberos context per TCP connection. Use the [test realm](kerberos.md)
and a fresh working directory on disposable ext4. The examples exercise
15-second windows. The unsigned control runs under the same launcher.

```bash
cargo build --release --locked --workspace --all-features
bash verify/kerberos.sh cargo test --locked -p glidenfs-verify --features krb5i \
    --bin glidenfs-verify signed_load_replies -- --ignored
ulimit -Sn 4096
v=$PWD/target/release/glidenfs-verify
bin=$PWD/target/release/glidenfs
realm=$PWD/verify/kerberos.sh
cd "$(mktemp -d "$PWD/target/load.XXXXXXXX")"
for profile in '64 4 640 150' '256 256 1024 60'; do
    read -r -a args <<<"$profile"
    for mode in signed sys sys signed; do
        flags=()
        if [[ $mode == signed ]]; then flags=(--krb5i); fi
        bash "$realm" "$v" load "$bin" "${args[@]}" --recovery "${flags[@]}" || exit 1
    done
done
```

The [Rust client](../crates/verify/src/wire/integrity.rs) uses
[RPCSEC_GSS v1](https://www.rfc-editor.org/rfc/rfc2203.html) with
integrity and mutual authentication. It checks the identities,
window verifier, reply verifier, protected sequence and body signature.
The NFS decoder checks negotiated sizes using the complete signed RPC
lengths. Closing the NFS session and client precedes GSS context
destruction. The library hides the returned quality of protection.
The [Python verifier](krb5i.py) separately checks the default value.

All grants in this profile use Alice's principal. Signed timers include
the client's encoding and verification work. The controls use a different
RPC envelope and client code path. These are whole-workload measurements.
Use the two-principal tests for authorization and revocation.

### Delayed writeback

Run the [separate candidate and Linux commands](linux/README.md#delayed-writeback)
on disposable guest disks to check how COMMIT handles previously
reported storage errors. This opt-in test is outside `mise run verify`.
The Linux reference currently fails the independent storage assertion
on the tested kernel. A run with every ignored verifier test enabled
includes that failure.

To exercise a failed sync with an unwritable diagnostic stream, run
the server test binary directly on Linux. Keep libtest capture disabled
so the diagnostic reaches `/dev/full`. Require one passing test. This
checks the affected export, its neighbor and draining on shutdown.

```sh
test_bin=$(cargo test --locked --release -p glidenfs --lib --no-run --message-format=json |
    jq -r 'select(.executable != null and .profile.test) | .executable')
"$test_bin" --nocapture --exact \
    volume::writeback::tests::one_failed_barrier_fences_only_its_export_and_shutdown_drains_the_rest \
    2>/dev/full
```

### Anonymous I/O

```sh
CANDIDATE=$PWD/target/release/glidenfs cargo test --locked --release -p glidenfs-verify live_anonymous_progress -- --ignored --nocapture
```

Requires Python 3 and [Linux file leases](https://man7.org/linux/man-pages/man2/F_SETLEASE.2const.html)
on the disposable fixture directory. A read lease blocks a writable
reopen for an anonymous NFS WRITE. The kernel signals the lease holder
before the second client starts. The second client must open, read and
close another file in the same directory while the original WRITE is
pending. Then the verifier releases the lease and checks both files
directly. The lease is a local synchronization mechanism, independent
of NFS client lease expiry.

### Admission under load

The opt-in local test below needs enough headroom for 512 socket workers
and four listeners. It checks RPC service, partial capacity, over-limit
closure, reuse and shutdown on a fresh server. It uses no kernel guests.

```sh
CANDIDATE=$PWD/target/release/glidenfs cargo test --locked -p glidenfs-verify live_admission -- --ignored --nocapture
```

### Replay capacity

This opt-in local test uses two, then sixteen, configured exports.
Two clients share a single export's reservation. The test checks a partial
grant, exhaustion, a live read on the neighboring export, replay of a
cached error after capacity returns, and exact reuse of partial and full
grants. The client derives an upper bound from the advertised payload
limits alone. It checks GlideNFS policy and makes no assumption that Linux
chooses the same limits. Run with a trusted release executable.

```sh
CANDIDATE=$PWD/target/release/glidenfs cargo test --locked -p glidenfs-verify live_replay_capacity -- --ignored --nocapture
cargo test --locked -p glidenfs --release --lib replay_slot_request_cost -- --ignored --nocapture
```

The second command times SEQUENCE admission and completion in one slot,
including retention of the request and optionally a 64-byte suffix. It
excludes RPC, storage, network traffic and replay hits.

### Full slots and paginated directories

```sh
export CANDIDATE=$PWD/target/release/glidenfs
cargo test --locked -p glidenfs-verify live_replay_payload_occupancy -- --ignored --nocapture
cargo test --locked -p glidenfs-verify live_readdir_pagination -- --ignored --nocapture
TMPDIR=/dev/shm cargo test --locked --release -p glidenfs --lib readdir_page_cost -- --ignored --nocapture
```

The first test fills the available large slots on one export with cached
WRITE and READ results, reserving a control slot. It compares replies
after a control overwrite, checks the file directly and samples RSS. It
does not retain the large payloads as trace files. The second test
interleaves two TCP directory walks with different page sizes and checks
the backing namespace after RENAME. For a FILEHANDLE request it checks
which child descriptors remain open via Linux /proc across a rejected
page, an exact fit and a repeated listing. The last command times local scans
of numbered files with 4 KiB result pages and no requested attributes.
It includes result decoding and checking every name. Creation and cleanup
are outside the timed section. Use a scratch filesystem with room for
16,384 files.

For concurrent directory changes, use the same release candidate and
[KVM setup](linux/README.md) as the paired operations test.

```sh
CANDIDATE="$PWD/target/release/glidenfs" cargo test --locked -p glidenfs-verify --bin glidenfs-verify live_ext4_directory_changes -- --ignored --nocapture
```

Two TCP clients issue READDIR and RENAME against a shared directory in
each disposable ext4 guest. The test saves both clients' wire captures
and checks the backing files from inside the guest. Inspect stderr and the
run log for the [known Linux page-size failure](protocol.md#directory-continuation)
even when the candidate passes.

### Moving directories between parents

The [move checks](protocol.md#renaming-directories) use three clients
on each ext4 guest and repeat the sequence locally with a 64-descriptor
limit. Use the same KVM prerequisites as above, Linux procfs and
`prlimit`. The third client creates and removes 32 scratch directories.

```sh
CANDIDATE="$PWD/target/release/glidenfs" cargo test --locked -p glidenfs-verify --bin glidenfs-verify directory_moves -- --ignored --nocapture --test-threads=1
```

Inspect `reader.wire`, `writer.wire` and `churn.wire`, the per-round
parent observations in each manifest and the local `inodes` file for
descriptor state. The standard conformance command separately checks
conflicting replacements and their replays.

To force eviction between the backing rename and the server's return
from the syscall, install `strace` on the host and run the following
additional check. Only the disposable candidate guest runs the tracer.

```sh
GLIDENFS_TRACE_MOVES=1 CANDIDATE="$PWD/target/release/glidenfs" cargo test --locked -p glidenfs-verify --bin glidenfs-verify live_ext4_directory_moves -- --ignored --nocapture
```

The guest limits GlideNFS to 100 descriptors and uses
[`delay_exit`](https://man7.org/linux/man-pages/man1/strace.1.html)
to hold the writer for 150 ms after each successful rename. The
[trace check](linux/moves.awk) requires all 16 interleavings. Inspect
`candidate/stderr` for syscall evidence and `candidate/stdout` for
`OBSERVED MOVES 16`. Keep this separate from ordinary runs and timings.

### Unequal load

An optional last argument multiplies the cycle count and rate on volume
zero. All other volumes keep their original arrival times. The input
rate is the baseline total. For example, this sequence gives each of
three neighboring volumes 160 cycles/s. Volume zero gets 160 cycles/s
in each control and 10,240 cycles/s in the intervening trials.

```sh
ulimit -Sn 4096
v=$PWD/target/release/glidenfs-verify
bin=$PWD/target/release/glidenfs
work=$(mktemp -d /dev/shm/glidenfs-skew-XXXXXXXX)
cd "$work"
for factor in 1 64 1 64 1; do
    "$v" load "$bin" 64 4 640 250 "$factor"
done
for factor in 1 512 1 512 1; do
    "$v" load "$bin" 256 256 1024 100 "$factor"
done
```

Each trial starts a fresh process. Use an executable tmpfs for this local
exercise. Each lasts 25 seconds plus setup, drain and shutdown. Compare
volumes 1 and up across trials. Their aggregate is also reported as
`neighbors` under skew. Report the worst volume as well. The 256-volume
trial has only 100 observations per unaffected volume. One outstanding
request per worker means that dispatch may lag the offered schedule.
`sent_in_window` counts dispatches and `in_window` counts successful
completions. Jain's index uses each volume's fraction of scheduled work
completed in the window. It can equal one even if all volumes fall behind.

## Matched guests and GlideFS

Use trusted local binaries. The extra stages need QEMU, qemu-img and the
util-linux setpriv tool. Use a private temporary location with room for the
images. A tmpfs puts the raw image and GlideFS cache in memory.

```sh
cargo build --release --locked --workspace
v=target/release/glidenfs-verify
bin=target/release/glidenfs
glide=$(command -v glidefs)
TMPDIR=/dev/shm "$v" paired "$bin"
TMPDIR=/dev/shm "$v" paired "$bin" "$glide"
TMPDIR=/dev/shm "$v" shared "$bin" "$glide"
```

`paired` boots two matching guests. One runs Linux nfsd and the other runs
the specified binary as UID 1000. Both receive the same six-operation workload.
The verifier compares operation results, fields, read bytes and direct
backing-file observations before reporting timing. Round zero is warmup.
The remaining six rounds alternate order. Timing includes the client,
RPC processing, virtual network, guest and storage. `shared` exercises the
two-client mounted tests against each server on GlideFS. These runs are
separate from the ordinary local comparison.

The optional [GlideFS launcher](linux/glide.sh) starts an unprivileged daemon
per server with a temporary cache, a private Unix socket, a 64 MiB NBD export
and an in-memory object store. It compares the seeded ext4 image with the
NBD device before boot. QEMU attaches NBD as the guest's virtio disk. The
guest mounts ext4. No host filesystem is mounted. Results cover live behavior
only. Inspect guest stderr for shutdown errors. The daemon and its temporary
data are discarded after each run.

## Investigate a mismatch

Keep the printed run directory before cleaning Cargo output. Native runs use `target/verification/<id>`. See `verdict`, per-side `manifest`, `stdout`, `stderr`, `events`, `fields` and the top-level diff when generated. A parser failure identifies the request where checking stopped. Partial captures can be useful even though they cannot pass. The manifest records the fixture or binary digest, input parameters and backing observations. Linux stderr records kernel and tool hashes. These are private local diagnostics, editable by the developer. Upstream logs are separate under `target/pynfs.*`.

```sh
# Set RUN to a wire comparison directory. Use the original iteration count.
"$v" compare "$RUN/linux/rpc.wire" "$RUN/candidate/rpc.wire" 4
"$v" exact "$RUN/linux/rpc.wire" "$RUN/candidate/rpc.wire" 4
```

Both commands regenerate every request, validate complete captures and report the first unequal reply and byte offset. The format alternates CALL and REPLY, each preceded by a four-byte big-endian length. TCP fragmentation is discarded. The second command also requires identical RPC reply bytes, including opaque values. Even two clean Linux servers usually fail that diagnostic. Neither offline command checks live mounts or backing data.

Reproduce a difference on a fresh reference, identify the applicable RFC requirement, add a regression case and rerun the affected stage. Preserve unexpected Linux results and distinguish fixture mistakes from differences allowed by the protocol. Finish with the full candidate comparison. See [the first calibration](results.md).

## Gaps

[The operation inventory](operations.tsv) records the [§17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) statuses, feature conditions and references with [XDR operation numbers](duvet/README.md#operation-inventory). The static wire scenario touches parts of 17 of 38 required forechannel operations. The inventory gives no credit for fully implementing any operation. The mounted and upstream layers assert additional behaviors separately.

Major gaps include full operation and error coverage, callback errors, delegation and recall, concurrent slots and owners, dropped replies and reconnects, restart during grace, lease renewal under load and lock reclaim, persistence across crashes, permissions across identities, RPCSEC_GSS, production tenant authorization and qualification on native persistent GlideFS storage. See the narrower [crash checks](linux/persistent.md). Checking bytes after COMMIT cannot demonstrate crash durability or prove a replay executed exactly once. The suite covers neither NFSv4.0 nor NFSv4.2.
