# GlideNFS local results · 2026-12-18 UTC

## Current server

The development binary has SHA-256
`8da43792fde7511b26f30c123647382270163f3b1aa37b9ab31bd975e5cacf3c`.
**No production acceptance area is complete.** The default fixture still
trusts one OS identity. See [release criteria](../ARCHITECTURE.md#what-would-qualify-a-release)
and [protocol gaps](protocol.md). Results below belong to individual builds.

### Client network during recovery

`mise run check` and ShellCheck passed. Two [live remount runs](restart.md#live-glidefs-remount)
used `GLIDENFS_TRACE_RESTART=1`, Linux 6.12.74, probe `e03cde2d` and
GlideFS `2a0e29aa` with the memory object store. Both verified the
original inode and bytes, synced write, lock conflict, handoff and
client unmounts. Times are cumulative from the restart request.

| Client path | Remounted | Server ready | Recovery check |
| --- | ---: | ---: | ---: |
| Private Ethernet (`--direct`) | 35 ms | 39 ms | 92 ms |
| QEMU TCP forwarding | 40 ms | 45 ms | 61,500 ms |

With forwarding, the clients entered TCP_CLOSE_WAIT 61.117 and
61.272 seconds after the first post-restart RPC transmissions.
Both finished RECLAIM_COMPLETE within 80 ms of CLOSE_WAIT. The long
wait preceded detection of the closed connection. One run per path
cannot establish a latency distribution or identify the responsible
forwarding component. The forwarded run logged GlideFS flusher errors
on shutdown despite the NFS controller returning success. Clean
storage shutdown remains unverified.

The memory backend cleanup now checks the process exit and the full
error log. Synthetic controls accepted a clean exit and rejected a
nonzero exit and a logged error independently. On another direct run
the NFS recovery check took 138 ms. A cancelled storage task caused
the overall test to fail as intended.

### Disk-backed mounted recovery

The [four-guest test](linux/persistent.md#mounted-restart-and-clean-reopen)
used the same server and probe, sibling GlideFS `1b096277` from
`457387d7`, MinIO `7c5bd851` and test adapter `4a353d79`. The first
trial timed out during client A's create. The second completed the
remount in 4.711 s, reached server readiness in 4.715 s and checked
recovery at 6.318 s. Both clients unmounted after lock handoff.
The 64 MiB readback had SHA-256
`6a40b7912d619c57955e8f2d83dcf870f687e79e48e2bfe2f3b9bc43d0852b94`.
Read-only e2fsck passed and debugfs returned client B's final bytes.

**Both trials failed overall.** On the second, GlideFS logged a failed
PUT while draining on disconnect, then logged that disconnect drain
was complete. The controller rejected the error before fresh-cache
verification. The first image shows what the live cache served.
It cannot establish what reached the bucket. Host I/O pressure was
high throughout. These are diagnostic timings only.

## Earlier build 5bfd799f

SHA-256 `5bfd799f792c6273833d3e58f7a0d94b20b86bc166855ffc969498c9b69a540d`.

### Recovery on local ext4

The [restart wire client](restart.md) failed on `84eff205`. The server
major identity and scope changed. PUTFH returned STALE before any LOOKUP.
An intermediate build restored the handles but returned NO_GRACE on a
valid reclaim and accepted an ordinary open and read prematurely.

On `5bfd799f` the independent client passed the main test, six edge
cases, the cold namespace test and the 92-second expiry test. The
successor reclaimed the lock after a second crash. The original
claimant that missed grace received NO_GRACE. In a separate run the
original client survived two server crashes within one grace period.
The candidate still advertises volatile handles.

The [mounted test](restart_mount.py) failed with EIO on the held
descriptor on `84eff205` in default mode. All five runs passed using
`--recovery` on `5bfd799f`, Linux 6.12.74 and guest probe
`e03cde2d685fb6621a5af05188e34aa9f493686feec1ec78229cf9421f96c668`.
Observed recovery intervals were 171, 646, 248, 488 and 160 ms
(median 248 ms). Both guests cleanly unmounted each time. This
measures one small ext4 tree, AUTH_SYS and two mounted clients.
It includes a backing read and a second lock attempt after reconnect.

The same binary passed the main restart test, six edges, namespace
test and 92-second expiry test using Kerberos integrity with two export grants and new GSS
contexts after restart. Each server launch verified both cross-export
refusals. No kernel client used Kerberos for a restart in these tests.

### Live GlideFS remount

The [remount probe](restart.md#live-glidefs-remount) used GlideFS
`2a0e29aa02c723ca47e2b4d78a97ffe829254bf105e6caf41aed4e282cac8d22`
with a memory object store and a third KVM guest. The sibling build
`1b096277` declined that backend because conditional DELETE is unavailable.
Neither result qualifies persistent storage.

The first run finished the data and lock checks in 62.289 seconds.
GlideFS reported a canceled flush task during teardown. With the RPC
timeout reduced from 600 to 50 deciseconds, the same checks took
61.401 seconds and the controller timed out waiting for the guest's
shutdown response. Both runs are inconclusive for clean shutdown.

After switching the shutdown command to a second USR2, the default
timeout run passed in 61.197 seconds. The test confirmed the ext4
remount, unchanged nonempty client snapshot, original inode and data,
synced held-descriptor write, continued exclusion, handoff, unmounts
and server stop. The two independent client traces showed 55.129 and
61.074 seconds between the initial SEQUENCE setup and the respective
BADSESSION responses. The writer finished RECLAIM_COMPLETE about
59 ms after BADSESSION. The cause of the delay before those responses
is unresolved. The direct and guest tests differ in network topology,
storage and restart procedure. These timings cannot isolate GlideFS cost.

### Default listener regression checks

`mise run check` passed. The release library passed 97/97 tests with
all opt-in cases enabled under a disposable Kerberos realm. The
recovery state tests covered the exact grace boundary, loss of an
incomplete client and a failed snapshot publication. Three independent
wire tests of Kerberos revocation also passed outside recovery mode.
During the first `mise run verify` the
client launcher changed while Bash was reading it and the guest
teardown failed with exit 127. A new run passed with the finalized
launcher. Both servers passed the 113-case extended and separate
16-case special-file profiles. Both mounted profiles passed. Of 87
wire comparisons with 20 retries, two were byte-identical. These
checks exercised the default listener, outside recovery mode.

## Earlier build 84eff205

SHA-256 `84eff2057872f3521b88edbbfbff95205634f43666da379a4ec5fca5e49043b6`.

### Kerberos and revocation

The [independent Python wire client](kerberos.md#signed-nfsv41-operations)
passed 10/10 runs with fresh local MIT realms. Each run checked two
listener grants, cross-export refusal in both directions, refusal of
AUTH_SYS, signed reads and FILE_SYNC writes, replay across a fresh TCP
connection and GSS context, SECINFO_NO_NAME, revocation and DESTROY.
The original write replay returned its old bytes while a later overwrite
remained on disk. After revocation the old principal could get neither
the cached result nor a fresh write. The other principal kept writing.
This covers two single-principal exports on a disposable filesystem.

The separate [Linux kernel test](kerberos.md#linux-kernel-mount)
passed 5/5 fresh mounts with Linux 6.12.74, rpc.gssd and GSS Proxy.
Each checked active NFSv4.1 `sec=krb5i`, read the seeded file, created
and synced a second file, unmounted and checked both backing files.
The client needed explicit mutual authentication through GSS Proxy.
The unmodified rpc.gssd defaults failed here. Each guest used one
machine principal. Encrypted traffic, protected callbacks, per-user
access and persistent storage remain untested in this mode.

Source review found that each export acquires the same service credential
separately. New context negotiation also checks up to 64 entries under the
table lock used for data requests. Measure startup cost at 256 exports
and signed request latency during context churn before tuning either.
The revocation acknowledgment covers reply transmission. It can precede
the last request's lease renewal.

### Linux comparison on the same executable

`mise run check` and 89/89 release server tests passed with the Kerberos
feature enabled. The [trusted fixture](README.md) passed `mise run verify`,
including 87 semantic wire comparisons with 20 retries, two-volume
isolation, both mount profiles and 113/113 pinned cases on both servers.
Only 2/87 replies matched byte for byte. The separate [special-file
profile](suite.md#existing-special-files) passed 16/16 on both. The
prior `15dea20d` executable failed all 16 with ACCESS on lookup.
The guest limits these tests to existing metadata on a nodev mount.
All five [lease cases](suite.md) passed on both servers, including
conflicting opens and locks after real expiry and the unconfirmed
client ID case. These tests leave restart and reclaim unproved.

The two callback and one binding cases still passed on GlideNFS and
failed on Linux, so both paired comparisons failed. See the [specific
differences](#callback-probes-and-connection-binding). The 134 paired
passes and three differences leave 129 of 266 outside those runs.
Those include 18 NFSv4.2 cases.

## Earlier build 15dea20d

SHA-256 `15dea20d3648157d12433eee0e7407eec60f6dfc93f3503031edf6b912fd4eb4`.

### Protocol comparison

`mise run check` passed, as did 84/84 release server tests including
the opt-in tests. `mise run verify` passed RPC, conformance, two-export
isolation, 87 semantic wire comparisons including 20 retries, both
11-step mount profiles and 113/113 pinned cases on each server. Only
2/87 replies matched byte for byte. EXCHANGE_ID capabilities and
callback path status differed.

Separate callback and binding comparisons **failed**. GlideNFS passed
CSESS20, CSESS21 and DSESS9001. Linux passed none of those three.
The same discrepancies are described [below](#callback-probes-and-connection-binding).
150 of 266 pinned cases were outside these runs.

### Returning slots under pressure

The [mounted and wire tests](README.md#returning-slots-under-pressure)
first failed on `7bf02e2e` at the reservation limit. No slot recall
arrived. The next build `296d0dc8` passed six mounted trials but
failed when the only solo SEQUENCE arrived between callback connections.
The enforced limit stayed at 15. A separate test showed an AUTH_SYS
probe could mark a session healthy when its pending recall no longer
fit. Both regressions are covered in the production state machine.

On the current build the Linux 6.12.74+deb13+1-amd64 client passed the
mounted test. With 918 slots reserved by a competing client, a callback
reduced the mounted client's limit from 15 to 7. A synced write matched
the backing file, the original NOSPC reply replayed and a fresh request
obtained eight slots. The mount closed cleanly. The independent wire
test passed the reconnect case and three reductions of eight, four and
two slots. It checked the old high-slot reply and a fresh refusal before
the same-slot successor. This exercises [RFC 8881 §2.10.6.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1)
and [§20.8](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.8).
The tests cover cooperative clients. A client renewing its lease can
still stall a recall. Delegations are absent.

Eight opt-in release checks passed, covering callback probes, both slot
recall paths, admission, anonymous progress, READDIR pagination, replay
capacity and occupancy. The last filled 933 slots with 69,632-byte
requests and 2,128-byte cached replies. All 933 replayed exactly.
The server reported 67,956 KiB high-water RSS at replay and 60,188 KiB
resident after logical release. Reusable budget and RSS differ.

### SQLite on 15dea20d

**The default-cache writer crash still fails on both servers.** In the
[two-client test](README.md#writer-death-during-a-transaction), B read
the uncommitted A:99 while reporting integrity `ok`. Its traced journal
lookups returned ENOENT. With positive-only caching A failed the final
scan. Both servers passed with `lookupcache=none`, with and without
`actimeo=0`. See the [earlier investigation](#sqlite-writer-crash).

The new [mid-transaction storage cut](README.md#storage-death-during-a-transaction)
passed on GlideNFS with GlideFS `1b096277`, MinIO and the serialized
conditional DELETE test adapter. The writer still held both files
after storage stopped. Before local SQLite recovery the 278,528-byte
database and declared journal records matched the pre-cut digests. The
recovered database matched the seed SHA-256 and contained only A:0.
The separate post-takeover cut recovered A:0 and B:1. These checks
preserve the local cache and WAL. Neither establishes recovery of the
mounted clients after a server crash.

The initial paired persistent runs **failed**. Linux timed out in
fixture setup for both cut scenarios. The separate 33-commit storage
test stopped before the cut on both servers when a competing writer
received SQLITE_BUSY. The failing BEGIN took 21.610 s on Linux and
14.201 s on GlideNFS. In the separate nonpersistent test both servers
passed the default-cache batch. The process ended before yielding
verdicts for the remaining two cache settings. A subsequent serialized
run passed all six nonpersistent batches across both servers with
defaults, `lookupcache=none` and `lookupcache=none,actimeo=0`. Each
persistent fixture failed with ENOSPC writing byte zero of the initial
image, before the workload began. None of those attempts tested recovery.

### Local load

One [25-second trial per shape](README.md#unequal-load) on loopback
with tmpfs, a shared host and other builds and guests running. Each
cycle contains six RPCs including COMMIT. Latency starts at scheduled
arrival and includes queueing. CPU seconds include setup and session
teardown. Every issued cycle finished and all backing files matched.

| Sessions / exports | Volume 0 multiplier | Offered cycles/s | Within window / scheduled | p50 / p95 / p99 ms | Server CPU s | Peak KiB |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| 64 / 4 | 1 | 640 | 16,000 / 16,000 | 0.411 / 0.940 / 4.212 | 3.63 | 8,924 |
| 64 / 4 | 64 | 10,720 | 267,995 / 268,000 | 0.303 / 0.511 / 1.725 | 40.47 | 8,936 |
| 256 / 256 | 1 | 1,024 | 25,600 / 25,600 | 0.603 / 5.413 / 12.420 | 5.81 | 30,956 |
| 256 / 256 | 512 | 3,068 | 76,622 / 76,700 | 0.303 / 4.096 / 23.622 | 12.40 | 30,980 |

With skew, the other three volumes finished 12,000/12,000 in the window
with combined p99 2.677 ms and worst volume p99 2.909 ms. The other
255 finished 25,499/25,500 with combined p99 5.179 ms and worst volume
p99 24.504 ms. Each of those 255 volumes had just 100 samples.
The earlier `296d0dc8` build measured 95.247 and 84.515 ms aggregate
p99 on the two skewed shapes. The runs were unpaired. Do not attribute
the difference to the code. These local checks lack matched nfsd,
authenticated traffic and persistent GlideFS.

## Earlier build 7bf02e2e

SHA-256 `7bf02e2edc279c9dd1afab743e7b4d9992c2739614122adf2635fa8fa8fc0d8f`.

### Callback probes and connection binding

The [six-connection verifier](README.md#callback-probes) failed on
`f36c23a4` at CREATE_SESSION. The requested backchannel flag was absent.
This build passed 21/21 runs. It also passed all 77 release
server tests, including callback retirement, stale replies, AUTH_SHORT
validation and the fallback when a wake descriptor is unavailable.

| Pinned cases | Linux 6.12.74+deb13+1-amd64 | GlideNFS |
| --- | --- | --- |
| Extended profile | 113/113 | 113/113 |
| CSESS20, CSESS21 | 0/2 | 2/2 |
| DSESS9001 | 0/1 | 1/1 |

Both [additional profiles](suite.md) **failed paired comparison**.
The Linux run saw no CB_NULL in either observation window. This does
not establish a protocol violation. The specific probe timing is a test
expectation. Linux also accepted an unbound DESTROY_SESSION despite the
association requirement in [§18.37.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.37.3).
GlideNFS rejected it and accepted it after SEQUENCE. 150 of the 266
cases were outside these runs, including the five separate lease cases.

The regular `mise run verify` passed RPC, conformance, two-export
isolation, 87 wire comparisons including 20 retries, both 11-step
mounted profiles and the extended profile. Across the wire comparisons
only 2/87 replies were byte-identical. The comparison checks semantics
and [reports specific differences](README.md). No CB_COMPOUND, callback
replay, recall or authenticated tenant path has been established.

### SQLite writer crash

**Ordinary Linux NFS caching exposed an uncommitted row on both servers.**
The [two-client test](README.md#writer-death-during-a-transaction) used
SQLite 3.46.1 with DELETE rollback journals, FULL synchronous mode,
remote locking and independent Linux 6.12.74+deb13+1-amd64 clients.
B first read the committed database. A started a new transaction and
spilled dirty pages. B's BEGIN returned BUSY. The server saw a changed
database prefix, a file length of 278,528 bytes and a 22,016-byte journal
with a header declaring five records both before and after A's SQLite
process died. This is a header and length check. SQLite itself performs
rollback.

| Linux mount settings on both clients | Linux nfsd | GlideNFS |
| --- | --- | --- |
| Defaults | B read uncommitted step 99 | B read uncommitted step 99 |
| `lookupcache=positive` | B recovered, A still saw the deleted journal | Same |
| `lookupcache=none` | Passed | Passed |
| `lookupcache=none,actimeo=0` | Passed | Passed |

**The full four-profile test fails.** With defaults, B's SQLite process
received ENOENT for `agents.db-journal` on each traced stat. The raw
server witness still saw the journal with the same SHA-256 after B's
read. SQLite returned integrity `ok`, counter 2 and rows A:0 and A:99.
Only A:0 had committed. A structural integrity check cannot establish
transaction isolation. The default-cache failure also reproduced without
tracing. This matches [Linux NFS lookup caching](https://man7.org/linux/man-pages/man5/nfs.5.html)
of both present and absent names. [RFC 8881 §10.8](https://www.rfc-editor.org/rfc/rfc8881.html#section-10.8)
allows a client to cache names between directory revalidations.
Correct locking of the database alone cannot ensure another client
will immediately see the separate rollback journal.

With positive-only caching, B found and removed the journal. The server
confirmed exact restoration before B committed its own row. After
that commit a second server check found a changed database and no
journal. A's next sidecar check still reported a 22,016-byte journal. That check stopped
before A reopened SQLite. The two settings that revalidate all names
passed the original-byte check, B's takeover and all three final scans.

The separate persistent test used `lookupcache=none`, GlideFS
`1b096277`, MinIO and the serialized conditional DELETE test adapter.
Both servers passed the writer crash and takeover, followed by a GlideFS
cut **after both client scans**. Both recovered images yielded exactly A:0 and B:1.
A separate debugfs extraction and SQLite 3.46.1 in-memory check found
counter 2, just the two original tables and a clean integrity result.
The local cache and WAL survived the cut. These runs establish neither
a safe general mount recipe nor recovery from losing a client kernel,
the server or local storage during a transaction. No NFS operation
or application-specific exception was added to make SQLite pass.

### SQLite on two independent clients

The [33-commit test](README.md#sqlite-across-two-mounts) passed on both
servers with ext4 under both cache settings. The persistent GlideFS
run also passed with normal caching, the same adapter and retained cache
as the previous build. After A's initial commit, B won all 16 turns, then
A won all 16 on both servers. The longest competing BEGIN took 4.705 s
on GlideNFS and 4.776 s on Linux. The longest COMMIT took 384 and 272 ms
respectively. Both recovered all 33 receipts after storage death. A
separate debugfs extraction of each 20,480-byte database and in-memory
SQLite 3.46.1 read agreed on the counter, every row and integrity.
This trial tested a cut **after** the commits, while both processes
still had the database open. Earlier writer timeouts remain unresolved.

## Earlier build f36c23a4

SHA-256 `f36c23a471b0bbe64e41611d857cc808721c6924e8bb50e589ba6acd24131338`.

### Isolation of anonymous I/O

The [live test](README.md#anonymous-io) blocks a writable reopen using a
Linux file lease. On `2502a9e3`, the other client's operation on another
file in the same directory timed out after 3,169,949 µs. The earlier
unit test holding an anonymous descriptor also failed to acquire the
export's open table. With the [per-inode guard](../ARCHITECTURE.md#anonymous-io-and-share-reservations),
the second client finished in 1,298 µs while the first was still blocked.
Five further release-verifier runs took 1,138, 580, 729, 1,401 and 712 µs.
Both final files matched every time. The unit test also checked a deny upgrade via
both a hard link and CLAIM_FH, plus access after client retirement.
This is a progress check under a controlled stall, not a throughput ratio.

### Two SQLite writers

[Reproduction and workload](README.md#sqlite-across-two-mounts). Two
Linux `6.12.74+deb13+1-amd64` guests used SQLite 3.46.1 over hard NFSv4.1
mounts with remote locks. Both servers passed the ext4 test with default
caching and again with forced revalidation. B read the old value and
received BUSY while A held a write transaction. After commit, B saw the
new value. Each run then exercised 16 transactions per client. Each
resulting 33-row ledger matched the receipts on both clients and directly
on the server. All three SQLite integrity checks passed per trial.

The memory-backed GlideFS experiment stopped before a mount because
the sibling binary required conditional DELETE. The persistent runs
used GlideFS `1b096277`, MinIO, the serialized conditional DELETE
adapter `23fbf493`, and retained local cache and WAL. Normal client
caching was enabled. **One of four pairs completed on both servers.**

| Attempt | Linux nfsd | GlideNFS |
| --- | --- | --- |
| First | Recovered all 33 rows | B reported BUSY on BEGIN and A missed the deadline |
| Repeat | Recovered all 33 rows | A reported BUSY on the first competing BEGIN |
| SQL statement profiling | A reported BUSY on the first competing BEGIN | Recovered all 33 rows |
| Profiling and descriptor checks after storage death | Recovered all 33 rows | Recovered all 33 rows |

Each BUSY failure happened during the competing batches, separate from
the deliberate initial conflict. In each failed batch the verifier
stopped before the storage cut. On the first profiled Linux run A spent
11.358 s on BEGIN IMMEDIATE while B finished four COMMITs and took
2.243 s for its next UPDATE. The [busy timeout](https://sqlite.org/c3ref/busy_timeout.html)
counts sleep time, so elapsed time can exceed ten seconds.

On the first profiled GlideNFS run, the longest BEGIN took 5.863 s and the
longest COMMIT took 637 ms. After the initial A transaction, the order
was 15 writes by B, 12 by A, one by B and four by A. Both guests reported
their local barriers after COMMIT. This version checked guest liveness
through the cut but did not independently check the open database
descriptors after storage death.
After restarting GlideFS and replaying ext4, a fresh guest read the
entire expected ledger, counter 33 and integrity result `ok`. Only
`agents.db` and the two original seed files were present. Both seeds
and the offline filesystem check passed.

On the last pair both servers completed all 33 transactions. The controller
confirmed both SQLite processes still had the database open via client
procfs **after** GlideFS was killed. The longest competing BEGIN and
COMMIT took 5.205 s and 284 ms on GlideNFS, 6.036 s and 365 ms on Linux.
After recovery a separate extraction with `debugfs` read both 20,480-byte
databases from the replayed images. A second comparison using Python's
SQLite 3.46.1 bindings in memory agreed with each original receipt,
counter 33, no missing sequence numbers and a clean integrity check.
The comparison used a different reader program with the same SQLite
library version. The checked-in test uses the guest SQL witness.

The test did not establish fair writer scheduling, reliable
recovery during a transaction or safety after losing the local cache.
The shared host had sustained I/O pressure. There is no basis to rank
servers from these trials or promise production SQLite support.

### Checks

`mise run check` passed. The release server passed 71/71 tests.
The RPC, conformance, two-export isolation and 87-pair wire checks
passed including 20 retries. Both 11-step Linux mount profiles passed
against both servers. Both passed 113 selected pynfs cases without skips
or warnings. This leaves 153 pinned cases outside the run.
The release verifier with opt-ins passed 36/38. The failures were
`live_sqlite_recovery` and `linux_delayed_writeback`. The GlideNFS
delayed writeback test still passed. SQLite profiling and post-cut
descriptor checks were added to the verifier after that run. The
server executable remained byte-identical. Repeating the three SQLite
tests with the final verifier passed the malformed-receipt tests,
all four ext4 mount combinations and both persistent cuts. The final
`mise run check` passed. The earlier failures remain part of the record.

## Earlier build 2502a9e3

The binary tested below has SHA-256
`2502a9e3163af8a95c4f1d52dd414e7367dbd63c4034192da281b76ef00271e5`.

### Rust error handling

An independent review identified a second failure during error reporting.
[Rust's stderr macro](https://doc.rust-lang.org/std/macro.eprintln.html#panics)
can panic if a diagnostic write fails. The writeback path held a lock and
the server responds to worker panic by stopping every export. The reviewer
also found a direct sync of a staged file that bypassed the export failure
latch. The staged file uses the latch in both builds below.

| Linux test | `73b76790` exit | `2502a9e3` exit |
| --- | ---: | ---: |
| [Writeback failure with stderr on /dev/full](README.md#delayed-writeback) | 101 | 0 |
| No arguments with stderr on /dev/full | 101 | 1 |
| Valid export with READY redirected to /dev/full | 101 | 1 |

The corrected binary returns startup errors and ignores failed diagnostic
writes. The storage test observed a fenced export, a functioning neighbor
and shutdown draining. It used the production Rust state transitions in a
unit test. It does not demonstrate progress when a diagnostic stream blocks.

`mise run check` passed. The release server passed all 70 tests. With
opt-in tests enabled the release verifier passed 33 of 34, including
all five live candidate checks. The only failure was the independent
Linux [delayed writeback](#delayed-writeback) check. A second parse of
the new captures confirmed IO on all eight GlideNFS COMMIT replies and
success with the original verifier on all eight Linux replies. Direct
reads still showed the original zeros on both servers.

### Network and reference checks

`mise run verify` passed. The RPC and conformance scenarios ran on both
servers. The wire comparison validated 87 pairs and 20 retries. Two
replies matched byte for byte. The two-export test rejected foreign
session, file and state identifiers in both directions. Linux nfsd and
GlideNFS each passed the 11-step mount scenario with two client kernels
at both cache settings. Both observed the rename after 1 ms under forced
revalidation. With ordinary caching the delays were 29,350 and 29,793 ms
respectively. Both servers passed the [113 selected pynfs tests](suite.md)
with zero warnings or skips. The other 153 pinned cases remain outside
this run.

### Load and shutdown

Two [210-second local runs](README.md#local-multiplexing-exercise) ran
simultaneously on loopback and tmpfs. All 188,160 six-RPC cycles completed
inside the window, with zero failures and no unissued work. The writes
returned UNSTABLE, COMMIT succeeded and every final file matched. The
in-window Jain index was 1.0 in both runs. Both servers exited cleanly
on SIGINT after client teardown.

| Sessions / volumes | Offered and completed cycles/s | Scheduled p50 / p95 / p99 / max, ms | Server CPU, s | Peak RSS, KiB | Exit, ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 640 | 0.407 / 1.053 / 4.897 / 337.042 | 28.77 | 8,756 | 996 |
| 256 / 256 | 256 | 0.430 / 1.340 / 5.409 / 457.277 | 12.87 | 30,872 | 656 |

Sampling each server and load generator about every 250 ms showed no
major faults in `/proc/PID/stat` and no swap in `/proc/PID/status`.
This trial did not reproduce the [earlier stalls](#concurrent-local-runs).
The server change dealt with error reporting. Do not attribute timing
differences to that change. These are fixed offered rates, with no
saturation search, matched Linux measurement or confidence interval.
The code review identified two possible costs for separate measurement.
An anonymous write can hold the export's open table lock across I/O.
A stable write following an unstable one can sync two file descriptions
to check for prior errors. Neither cost has been isolated in these runs.

### GlideFS recovery

This run used the [same storage fixture](#persistent-storage) as
`73b76790`. All five immediate cuts passed on GlideNFS. The Linux
fixture missed READY before CREATE and passed the other four cuts.
Repeating with unchanged deadlines passed all ten cuts. All COMMIT
trials started with UNSTABLE. Both sides passed the mount
cut with two Linux client kernels, including the offline namespace,
file contents and link checks.

The first 16-session trial failed on both servers before the crash.
Linux completed 68 cycles, failed two requests and left 58 unissued.
GlideNFS completed 89 and left 39 unissued. Both exceeded the drain
deadline. Neither produced a recovered-image verdict.

With the other GlideNFS tests stopped, the second 16-session trial
still **failed overall**. Linux completed 51 cycles and left 77 unissued.
GlideNFS completed 128 and the recovered 1 MiB image matched the model.
Only 16 cycles finished in the two-second window. The other 112 finished
late, with total elapsed time 6.065 s and scheduled p99 of 4.476 s.
This verifies one recovery with the original WAL and cache. Neither
trial sustained the offered 64 cycles/s. The host had high I/O pressure.
The cause of the delays and the relative performance remain unresolved.

## Writeback build 73b76790

The writeback test executable has SHA-256
`73b76790eefc6099c6b97a0dfa9de642f2a4dc95185f42007446ad701d6f7117`.

### Delayed writeback

A separate file description observed an actual EIO on the first 4 KiB of
a preallocated ext4 file. After restoring the block mapping, direct reads
of both the file and its underlying block returned the original zeros.
An NFS READ had returned the new data before the independent fsync.
[The test](linux/README.md#delayed-writeback) used disposable KVM guests
with Debian kernel `6.12.74+deb13+1-amd64`. Each row covers two fresh
guests, with the file kept open and with early CLOSE as a stress case.
Each guest received two whole-file COMMITs, each retried with a fresh XID.

| Server | First COMMIT | Fresh sequence | Backing bytes | Verdict |
| --- | --- | --- | --- | --- |
| GlideNFS `e7ce9761` | OK, original verifier | OK, original verifier | Old | Failed |
| Linux nfsd on this kernel | OK, original verifier | OK, original verifier | Old | Failed |
| GlideNFS `73b76790` | IO | IO | Old | Passed error reporting |

The original verifier would let the client discard the only remaining
copy of an unstable write. The [COMMIT requirements](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3)
and independent storage observation take precedence over matching the
reference here. A separate parse of the six captures checked each XID,
the original write verifier and all 24 COMMIT results. Each cached
operation result matched its original. Linux changed only the callback
path flag on replay. The corrected server also rejected another stable
WRITE. It detected the loss and did not restore missing bytes.

This test covers one localized failure schedule. It says nothing about
other kernels or a storage layer that silently drops a write and reports
success. [The export fence](../ARCHITECTURE.md#writeback-and-commit) is
in memory. Recovery still needs independent evidence before an affected
volume can return to service.

### Checks and limits

`mise run check` passed, including strict Clippy, 66 server tests, 28
verifier tests and the compile-fail doctest. With all opt-in release
tests enabled, the server passed 70/70. The verifier finished **33 passed,
1 failed**. The failure was `linux_delayed_writeback` above. It remains
a failing independent assertion. All five candidate live tests passed,
including 512 simultaneous connections, pagination, reservation reuse,
933 full-slot cached replies and the delayed error. The storage error
tests also include local checks of concurrent writers, pressure fallback,
failed shutdown reporting and a healthy second export.

The RPC, conformance, two-export isolation and 87-pair wire checks passed.
Both servers completed both 11-step Linux mount profiles. Under ordinary
caching the clients observed the rename after 29,718 ms on Linux and
27,172 ms on GlideNFS. Under forced revalidation the corresponding times
were 1 and 11 ms. These include client cache behavior.

Both servers passed all 113 selected [pynfs cases](suite.md) with no skips
or warnings. This leaves 153 of the 266 pinned cases outside the run,
including the five timed lease cases.

### Persistent storage

The [immediate and shared-volume cuts](linux/persistent.md#shared-volume-recovery)
used ext4 over NBD on GlideFS revision `457387d7` (executable `1b096277`),
MinIO and the serialized conditional DELETE adapter `23fbf493`. Recovery
retained the original cache and WAL. This does not exercise native object
store preconditions, cache loss or recovery on another host.

* Linux and GlideNFS both passed all five immediate cuts after CREATE,
  FILE_SYNC, COMMIT, RENAME and REMOVE. Both COMMIT trials started with
  UNSTABLE replies. Recovered data and directory state matched the
  independent expectations.
* Both passed the cut with two Linux clients still mounted after rename.
  The recovery guest verified the link identities, namespace, ownership
  and final file contents.
* GlideNFS passed the 16-session shared-file cut twice. Both trials
  completed 128 UNSTABLE write, COMMIT and read cycles. The second had
  one late completion. The recovered 1 MiB images matched the model.
  **Both paired runs failed overall.** Linux returned no measured cycles
  after setup errors on the first run. In the repeat it completed 46
  cycles and missed the drain deadline with 82 unissued. No Linux
  recovery verdict is available for this scenario.

### Concurrent local runs

Two [210-second workloads](README.md#local-multiplexing-exercise) ran
simultaneously in separate processes on loopback and tmpfs. Every cycle
completed inside the window. All writes returned UNSTABLE and the final
images matched. Scheduled latency includes time waiting for dispatch.

| Sessions / volumes | Cycles | Scheduled p50 / p95 / p99, ms | Dispatch to completion p99, ms | Server CPU, s | Peak RSS, KiB | Exit, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 134,400 | 0.457 / 6.001 / 2179.513 | 6.512 | 29.93 | 8,760 | 1,007 |
| 256 / 256 | 53,760 | 0.481 / 5.201 / 2147.063 | 8.700 | 13.96 | 30,932 | 837 |

All 2,828 and 870 cycles taking longer than one second were scheduled
between seconds 65 and 73. Both processes saw at least one cycle take over
six seconds after dispatch. These measurements include the stall.
They establish neither its cause nor performance parity with Linux.

Repeating the same workloads one at a time also verified every cycle
inside the window. Other jobs continued on this shared host.

| Sessions / volumes | Scheduled p50 / p95 / p99, ms | Dispatch to completion p99, ms | Server CPU, s | Peak RSS, KiB | Exit, ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 0.434 / 7.425 / 4510.945 | 4.246 | 29.56 | 8,772 | 1,007 |
| 256 / 256 | 0.487 / 1.593 / 4.245 | 3.406 | 14.25 | 31,052 | 253 |

In the 64-session repeat, 4,472 cycles took more than one second from
scheduled arrival. All were scheduled between seconds 94 and 110.
141 took over a second from dispatch. The slowest took 9.06 seconds
after dispatch. The host's `/proc/pressure/memory` full-stall counter
advanced by about 7.6 seconds in the ten seconds starting 100 seconds
after launch. The 256-session repeat had no cycles over a second.
These observations do not identify which process caused the stall.

## Earlier build e7ce9761

The server under test is SHA-256
`e7ce97618787917c43de2799b5d843c9be42fd7f280e82f50ac245115d9a2d2c`.
This is a trusted, single-identity fixture. **No production acceptance
area is complete.** See [release criteria](../ARCHITECTURE.md#what-would-qualify-a-release)
and [protocol gaps](protocol.md). Each section below identifies its build.
Earlier results do not transfer to a new binary.

### Rust and protocol review

The workspace forbids unsafe Rust in both crates. `mise run check` passed
formatting, strict Clippy, 61 server tests, 28 verifier tests, the
compile-fail doctest, documentation and the release build. The release
build matched the tested executable byte for byte. All 65 server library
tests passed in release mode with the four timing experiments enabled.
All 32 release verifier tests passed with the four live tests enabled.
These commands exercise a new build on a host with the [Linux fixtures](README.md).
The verifier now includes the independent Linux assertion above.

```sh
ulimit -Sn 4096
export CANDIDATE=$PWD/target/release/glidenfs
sha256sum "$CANDIDATE"
TMPDIR=/dev/shm cargo test --locked --release -p glidenfs --lib -- --include-ignored --test-threads=1
cargo test --locked --release -p glidenfs-verify -- --include-ignored --test-threads=1
mise run verify
```

Independent Rust reviewers checked reservation ownership, lock order,
client replacement and directory continuation. The tests exposed loss of
incumbent open state on a failed cleanup, reuse of a retired handle and
incorrect backchannel limits. The revised implementation checks all cleanup
locks first, marks the final unlink under the inode change lock, and
preserves both backchannel counts. This review did not cover a production
identity provider or certify third-party dependencies.

This earlier build reopened a file at COMMIT after UNSTABLE writes. [Linux writeback error tracking](https://docs.kernel.org/filesystems/vfs.html#handling-errors-during-writeback)
can miss an earlier error on that new file description. The later
[delayed writeback test](#delayed-writeback) reproduced this problem.

### Local costs

The [slot](README.md#replay-capacity) and [directory](README.md#full-slots-and-paginated-directories)
tests use optimized Rust test binaries. Medians below are five samples per
configuration. Each slot sample covers 100,000 admissions and
completions on the same slot. Each directory sample covers a walk on tmpfs
and validates all names, using 4 KiB replies with no attributes. They
exclude network transport. The baselines predate buffer reuse and the
directory checkpoint respectively.

| Work | Before | Revised |
| --- | ---: | ---: |
| 96 B request, cached | 60 ns | 42 ns |
| 4 KiB request, cached | 101 ns | 83 ns |
| 4 KiB request, uncached | 103 ns | 74 ns |
| 1,024 names, 9 pages | 1.690 ms | 0.497 ms |
| 4,096 names, 33 pages | 13.033 ms | 2.894 ms |
| 16,384 names, 130 pages | 269.069 ms | 11.633 ms |

The largest scan ranged from 254 to 433 ms before and 10.7 to 13.6 ms
after. Interleaved readers can displace each other's checkpoint. These
unpaired local samples on a busy host establish no network ranking or
GlideFS latency bound.

### Network checks

[The extended profile](suite.md) passed 113 of 113 selected pynfs tests
on Linux nfsd and this executable with zero warnings, failures or skips.
153 of the 266 pinned cases were outside this run, including five timed
lease cases last verified on an earlier build. The live comparison did
not use Ganesha.

The scripted RPC, conformance and two-export isolation checks passed on
the release executable. The wire check validated 87 request/reply pairs,
including 20 retries. Two whole replies matched byte for byte. The
reference also matched only two of its own full replies across repeated
runs. Server role flags and CB_PATH_DOWN differed as described
[below](#earlier-build-16d06daa).

Both two-client Linux mount profiles passed all eleven ordered steps on
both servers. With cache revalidation enabled, the first lookup after
removal returned ENOENT after 1 ms on each server. With ordinary caching,
the clients observed removal after 29,650 ms on Linux and 27,728 ms on
GlideNFS. These delays include client caching.

All four [opt-in TCP tests](README.md#admission-under-load) passed against
this binary. These used disposable local files and the server process
running as the test user.

* The admission run held 512 simultaneous connections on four exports,
  rejected two additional connections, transferred one slot and verified
  all 512 connections again. The process had 517 threads and 523 open
  descriptors. SIGTERM completed in 996 ms in this trial.
* Two clients exhausted the same export's reservation. With two exports the
  server granted 934 slots (58 full sessions and six further slots). With
  sixteen exports it granted 467 (29 full sessions and three further slots).
  Both clients saw NOSPC at exhaustion. A neighboring export still served
  a read. The peer reclaimed the exact partial grant, the original client
  recovered a full grant and a cached failure still replayed after release.
  The prior `8f0a771f` exceeded a payload-only ceiling of 935 by granting 944.
* The occupancy run used one control slot and 933 full 69,632-byte requests
  with 2,128-byte cached replies. All 933 replies replayed exactly with new
  RPC XIDs after a separate overwrite. Backing bytes matched at all three
  checkpoints. The client completed 2,055 RPC pairs on the busy export and
  ten on the neighbor. RSS rose from 2,412 KiB to 68,044 KiB when filled
  and was 68,260 KiB immediately after release. The test shows how much
  memory one busy export retained. The reservation limits logical replay
  storage. Overall RSS and allocator retention under churn remain open.
* Two directory readers saw all 1,002 names exactly once across 334 and
  167 interleaved pages. After RENAME, a stale verifier returned NOT_SAME,
  followed by a fresh 334-page walk. Build `2a8b0dcb` incorrectly returned
  BAD_COOKIE. The FILEHANDLE case left the descriptor count at ten on
  a 71-byte limit, then increased it by one at 72 bytes. PUTFH, GETATTR,
  repeat enumeration and LOOKUP agreed on the returned handle. The
  verifier checked 870 RPC pairs across both connections.
  The previous `bac7337a` retained an extra descriptor even after
  rejecting the 71-byte request as too small.

## Earlier build 8f0a771f

Server SHA-256
`8f0a771f9e8e35df61086f92dd5b11c27a561d30c381dc0ced3569191a1f5932`.

### Client observations

Linux nfsd and GlideNFS passed **118 distinct upstream cases**
with no warnings, failures or skips. Both saved captures
were rechecked with the release verifier. The [113-case comparison](suite.md)
and the five timed lease cases leave 148 registered cases outside the
tested set, including 18 targeting v4.2. The timed drivers took 114.68 s
on Linux and 543.05 s on GlideNFS. Leases were 12 and 90 seconds
respectively. These times include setup, deliberate sleeps and cleanup.

Both 11-step two-client Linux mount profiles and the two-export isolation
test passed. The wire scenario matched the expected observations for 87 RPC pairs including 20 retries.
Only two replies were byte-identical. The server role and 20 cached
callback path flags differed as described [below](#earlier-build-16d06daa).
The longer sweep validated the scripted relationships for 5,127 pairs
and 1,280 replays, again with only two byte-identical replies. Both
Linux controls agreed. Linux advertised MDS with referrals, GlideNFS
non-pNFS. Linux cleared CB_PATH_DOWN on the 1,280 retries and the
candidate retained it. The byte-for-byte comparison therefore differs.

The independent conformance test also checked **32 rapid overwrites of the
same 4 KiB range**. Each returned the expected bytes, produced a distinct
change value, and agreed with the metadata-only READDIR entry. It restored
the file and checked the backing image. Both servers passed this additional
test. The earlier `8421a6c0` binary failed on GETATTR at RPC 32. A separate
test on that version witnessed a rename with an unchanged directory
timestamp. The new [per-inode counters](../crates/glidenfs/src/volume.rs)
are volatile and assume exclusive ownership of the tree.

A second client witnessed two RENAME operations before the first client
discarded each unread reply. After reconnect, the client retrieved each
cached result twice. In the second scenario the suffix exceeded a 192-byte
reply cache. Both servers preserved the rename and returned
REP_TOO_BIG_TO_CACHE on GETATTR with no following GETFH result. The
verifier accepted only SEQUENCE-only DELAY responses while the original
operation was still pending.

In an earlier version the verifier closed the connection immediately
after sending. Three of six repetitions on `3c60fe2a` stopped on the Linux
side with no witnessed move. Those trials remain inconclusive. Observing
the move before closing passed six consecutive comparisons on that build.
This tests losing the reply after execution. It cannot establish when a
request cut off during transmission would execute.

### Rust and resource limits

Two builds in different target directories produced identical server bytes.
The local check passed formatting, Clippy, 48 server tests, 28 verifier
tests, one compile-fail doctest, documentation and a release build. Two
timing tests and the live admission test are opt-in. The latter was run
separately. A concurrent slot test submitted two contenders on each of
eight slots, withheld completion until all 16 had entered, and required
one execution and one DELAY per slot, then replayed the cached errors.

A separate reviewer checked both crates. Workspace code forbids unsafe
Rust. Dependency implementations, including rustix and signal-hook, lie
outside this policy. Production tenant authorization and an independent
review of that path are still outstanding.

The [admission test](README.md#admission-under-load) twice held 512 live
TCP connections across four exports. It verified two refusals, transferred
one freed slot and rechecked all 512 connections. Both runs had 517
threads and 523 descriptors. The second recorded 10,232 KiB peak RSS and
a clean SIGTERM exit in 780 ms. These RPC probes do not fill session
caches or exercise blocked storage. Unit tests refilled a 256-session
registry four times, checking original and reconnected sessions and
release of every strong reference after destruction.

The review also found linked inodes retained for the export lifetime,
a shared mutex across some synchronous filesystem operations, and
no global byte budget for replay state. The admission cap does not
resolve these [remaining limits](../ARCHITECTURE.md#limits-of-this-implementation).

### Sustained load on build 8f0a771f

One simultaneous pair of [210-second local runs](README.md#local-multiplexing-exercise)
completed all 188,160 measured cycles. All writes returned UNSTABLE, all
COMMITs succeeded and the final models matched. Latency starts at scheduled
arrival. Server CPU includes setup and client teardown.

| Sessions / volumes | Within window / scheduled | p50 / p95 / p99, µs | Server CPU, s | Peak RSS, KiB | FDs after clients left | SIGINT exit, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 134,399 / 134,400 | 499 / 7,546 / 18,456 | 30.77 | 8,564 | 23 | 923 |
| 256 / 256 | 53,760 / 53,760 | 513 / 9,006 / 21,131 | 13.50 | 28,240 | 1,283 | 322 |

One cycle finished 655,100 ns late. Queueing p99 alone was 9.41 ms and
11.37 ms respectively. For comparison, `8421a6c0` previously recorded
3.42 ms and 3.50 ms scheduled p99 in these layouts. The large difference
is unresolved. The host was shared, other guests ran concurrently, and
the measurements used loopback and tmpfs. They cannot establish the
cause, storage performance or parity with Linux.

### Unequal demand on build 8f0a771f

**The second 64× trial failed.** The [local schedule](README.md#unequal-load)
alternated three controls with two trials of one busier volume. Every
25-second trial started a fresh process. Raw per-cycle records were
rechecked for placement, arrival time, order, write stability and latency.
Values are in execution order. The neighbors kept the same demand
throughout each series.

| Sessions / volumes | Volume zero multiplier | Neighbor p99, ms | Worst neighbor p99, ms | Volume zero p99, ms | Late cycles, all volumes | Unissued |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 1 | 16.79 | 18.28 | 16.35 | 0 | 0 |
| 64 / 4 | 64 | 7.25 | 7.57 | 27.12 | 2 | 0 |
| 64 / 4 | 1 | 7.97 | 7.98 | 7.38 | 0 | 0 |
| 64 / 4 | 64 | 48.96 | 51.56 | 13,130.87 | 48,774 | 25,214 |
| 64 / 4 | 1 | 24.35 | 40.14 | 20.55 | 0 | 0 |
| 256 / 256 | 1 | 1.94 | 5.88 | 2.61 | 0 | 0 |
| 256 / 256 | 512 | 23.46 | 43.26 | 3,175.31 | 5,636 | 0 |
| 256 / 256 | 1 | 9.53 | 28.60 | 16.28 | 1 | 0 |
| 256 / 256 | 512 | 17.54 | 34.97 | 506.40 | 13 | 0 |
| 256 / 256 | 1 | 19.54 | 38.81 | 14.70 | 0 | 0 |

The 64× trials offered 10,240 cycles/s on volume zero and 480/s across
the other three. In the failure, 15 hot sessions exceeded the ten-second
drain allowance. Of 268,000 planned cycles, 194,012 completed on time
and another 48,774 completed late. Four of the 12,000 neighbor cycles
finished late. Unissued cycles are excluded from percentiles. The run
failed before checking final backing files or clean shutdown.

On that volume, p99 dispatch-to-completion was 17.12 ms, while p99
schedule-to-dispatch was 13.12 seconds. One outstanding cycle per client
made the backlog visible. From seconds 15 to 20 the busy volume finished
20,853 of a nominal 51,200 cycles per five seconds. The neighbors
finished 2,407 against a nominal 2,400, including earlier backlog.
The samples alone cannot locate the initial slowdown in client scheduling,
RPC, storage or the server.

In the 512× trials, one busy client requested 2,048 cycles/s. Each
neighbor requested four cycles/s. Each had only 100 samples. Both trials
completed and passed the backing checks. The first busy client delivered
45,564 of 51,200 cycles within the window, despite a volume fairness
index of 0.999953. Do not use that index alone to certify isolation.

### Recovery on build 8f0a771f

The [persistent profiles](linux/persistent.md) used the debug build of
GlideFS revision `457387d7`, digest `1b096277`, the single-writer
conditional DELETE adapter `23fbf493` and the original local cache.
This setup cannot establish native object-store compatibility, power
failure survival or recovery after losing the cache.

Linux and GlideNFS each passed all five ACK cuts, both with and without
a pre-drained seed. All 96 saved image and file hashes were rechecked.
OPEN with UNCHECKED4 and GETFH, FILE_SYNC, COMMIT after an observed
UNSTABLE, RENAME and REMOVE were exercised separately. The storage
daemon received a termination request after reply validation. Time from
the reply to actual process exit was not bounded.

The two-client mounted cuts passed for both servers. Both Linux clients
remained mounted through storage daemon death. A separate recovery guest
confirmed the replacement bytes, absence of the old name, inode identity
of the two hard links and symlink target. The lock was released before
the cut. These two trials added ten rechecked hashes.

The first 16-owner run failed. Linux finished one of 128 cycles inside
the two-second window, 29 by the 12-second deadline and 45 in total.
The other 83 never started. Linux did not reach the recovery cut.
GlideNFS completed 75 on time and all 128 in 8.20 s, then passed the
storage and recovery checks. Its scheduled p99 was 6.26 s.
The longer wire sweep ran concurrently. This is a failed pair, with
no timing verdict.

The repeat ran after the sweep ended. Linux finished one cycle in the
two-second window, 24 by the deadline and 40 total. The remaining 88
never started. GlideNFS finished 123 in the window and 128 in 2.03 s
with 89.77 ms scheduled p99. The second pair also failed. Both candidate
images recovered the expected 256 pages and all ten saved hashes were
rechecked across the two candidate trials. Neither Linux workload
reached the recovery cut. System-wide I/O pressure remained high on this
shared host. Neither pair supports a performance ranking.

## Earlier build 16d06daa

The binary under test is SHA-256
`16d06daa601acae21c5413e98709787e7f966cfd32f47482f2659cd2824c4d87`.
Two local builds with the workspace warnings policy produced identical
bytes. The build passed 41 server tests, 24 verifier tests and one
compile-fail doctest. Two timing tests are opt-in. The numbers below
apply to the trusted AUTH_SYS fixture. Production authorization, restart
state and performance qualification are outstanding.

Linux nfsd and this executable both passed **118 distinct upstream cases**
with no skips or warnings. The [verification loop](README.md) passed
113 twice. The separate [lease profile](suite.md) passed five more in
114.28 s on Linux and 501.35 s on GlideNFS. The other 148 registered
cases include 18 targeting NFSv4.2. Two independent Linux clients passed all
11 checks in each host-backed cache profile. The two-export comparison rejected
foreign file handles, open state and session IDs in both directions.
Only 2 of 87 RPC replies matched literally. The verifier reports the
server role difference and all 20 cached SEQUENCE flag differences.
It requires the remainder of each cached reply to match its original
on that server. A separate 256-iteration sweep checked 5,127 pairs
and 1,280 repeats. It found the same role difference, callback flags
different on all 1,280 repeats and two byte-identical replies.

The older binary (`68ef660e`) exited on signal 15 in the shutdown test.
The current process stopped successfully in 966 ms with a partial record
on one volume and an idle client on another. A simulated short write
completed the first reply and did not dispatch a second buffered request.
The five-second exit deadline applies to this idle test.

### Sustained multiplexing

Two simultaneous [210-second layouts](README.md#local-multiplexing-exercise)
were repeated once on shared loopback and tmpfs. All 376,320 measured
cycles (2,257,920 RPCs) finished inside the windows. Each write returned
UNSTABLE followed by a successful COMMIT. There were zero errors and
zero unissued cycles. All final backing images agreed with the model.
A second calculation checked each session, volume, cycle, arrival time,
dispatch, finish and write stability, then recomputed the percentiles.

| Run | Sessions / volumes | Cycles/s | Scheduled p50 / p95 / p99, µs | Worst volume p99, µs | Server CPU, s | Peak RSS, KiB | SIGINT exit, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 64 / 4 | 640 | 398 / 1,140 / 3,785 | 3,908 | 27.66 | 8,552 | unmeasured |
| 1 | 256 / 256 | 256 | 420 / 1,266 / 4,109 | 8,629 | 12.42 | 28,212 | unmeasured |
| 2 | 64 / 4 | 640 | 447 / 2,022 / 5,414 | 5,470 | 28.79 | 8,412 | 1,006 |
| 2 | 256 / 256 | 256 | 465 / 2,006 / 5,275 | 13,817 | 12.84 | 28,136 | 786 |

The second pair required clean exit within five seconds. CPU covers the
server through client disconnect, including setup. With clients gone,
4 and 256 volumes retained 23 and 1,283 descriptors, respectively, and
5 and 257 threads. The local soft descriptor limit was 4,096. Jain's
index for in-window completions was 1 on all four runs at equal fixed
demand. This does not test competing demand, sustained overload, peak
throughput or native storage. The worst volume had only 210 observations
in the 256-volume layout. There was no nfsd control at these scales.

### Persistent storage

The [recovery profiles](linux/persistent.md) used the sibling GlideFS
debug build `1b096277`, intact local caches and the single-writer MinIO
conditional DELETE adapter. All 24 combinations below passed. Repeating the mounted pair with the
release probe gave 26 passing trials in total. An independent check
verified all 126 listed file hashes across the five run directories.

| Profile | Linux nfsd | GlideNFS | Independent check |
| --- | ---: | ---: | --- |
| Kill requested next after ACK | 5/5 | 5/5 | OPEN(UNCHECKED4) + GETFH, FILE_SYNC, COMMIT after UNSTABLE, RENAME, REMOVE |
| Same operations after draining seed writes | 5/5 | 5/5 | Same directory and byte checks |
| After 16 clients finished | 1/1 | 1/1 | All 256 pages in the file including 112 untouched pages |
| Two clients still mounted | 1/1 | 1/1 | Replacement bytes, old name absent, hard link identity, symlink, modes and ownership |

The ACK tests request storage daemon termination after validating the
reply. They do not bound the time to process death. The mounted profile
runs the first nine steps with forced revalidation. It checks recovered
storage in a fresh guest without resuming either client.

The last profile first rejected a real directory on both servers because
the verifier omitted a leading zero in the debugfs mode. After adding
a regression test and requiring the exact `040755` representation, both
fresh runs passed. The two clients had already released their lock.
This leaves crash-time lock reclaim untested.

In the 16-owner trial each server completed 128 measured cycles with
128 UNSTABLE replies. Scheduled p99 was 21.40 ms on Linux and 23.39 ms
on GlideNFS. These are single two-second samples in fixed order on a
busy local host. The earlier `68ef660e` trials produced p99 pairs of
38.47/199.33 ms and 27.61/38.41 ms (Linux/GlideNFS). In a third pair
Linux finished eight cycles inside the two-second window and 48 by
the 12-second deadline. Another 16 completed late and 64 never started,
so that pair failed. No winner can be inferred. Whole-file COMMIT can flush a
second client's writes, which is why the isolated ACK cuts remain separate.

## Directory scans and wire errors

Release `68ef660ef0f8a8adeb591be534fd7faebcf3ace49401f205d73ac2137f2aefcb`
uses transient file descriptors for metadata-only READDIR and SECINFO.
The [directory test](../crates/glidenfs/src/volume/attrs.rs) enumerates
128 files and a symlink. The old path retained 130 mapped handles including
the root. The new path retains one. Requesting FILEHANDLE returns all 129
usable child handles. Issued handles remain pinned, so this resolves only
the incidental retention.

The server also preserves mandatory errors on uncached retries of
prohibited or unknown opcodes and rejects SET_SSV with INVAL under
SP4_NONE. A simulated broken pipe checks that lease renewal includes the
reply write even on an operation error and its cached retry.
The local check passed 40 server tests, 23 verifier tests and one doctest.
Two opt-in timing experiments are excluded from the default test count.

## Client lifetime and replay

The release `1360fd85238ca68a50cdc93b563d66a44b4a181a2a24024c00cc79dab4411b11`
uses one 90-second lease per client. Requests hold state through the final
reply write. The socket timeout was raised from 90 to 180 seconds to let
the client observe expiry on the same connection. The listener reclaims
expired clients even when there are no incoming connections.

On this exact build, Linux and GlideNFS passed the [113-case profile and
the five separate lease cases](suite.md) without warnings, failures or
skips. The timed lease drivers took 114.35 seconds on Linux and 507.55
seconds on GlideNFS. The advertised leases were 12 and 90 seconds.
The driver observed four matching sleep/wakeup intervals on each server.
This leaves 148 registered cases outside both profiles, including 18
targeting NFSv4.2. The mounted client profiles each passed 11 steps.
The wire run validated 87 RPC pairs and 20 cached replies. The candidate
retained CB_PATH_DOWN on all 20 replays where Linux cleared it. Only two
replies were byte-identical. The separate isolation profile passed for
two volumes in one process under a single effective OS identity.

A control without expiry (SHA-256
`3444fd75dfc9bcd8ac116c0c614071933ef827f8d8fbc2be5c95ac4ea23e539c`)
failed all five upstream lease cases. Three conflicting opens still
returned SHARE_DENIED, a lock returned DENIED and a late CREATE_SESSION
succeeded. The first implementation (`e71127708b086515d9c8d4cd06055de13dd5090992add0e4106dd95f04ee1acc`)
had five passes in the upstream table. Both early wrappers changed during
execution and failed at exit. Neither qualifies as a timed run. Two fresh
Linux controls passed the timed profile in 114.28 and 114.38 seconds.

An explicit release-mode [registry experiment](../crates/glidenfs/src/session/lifecycle.rs)
filled 1,024 client records and held one reply over its deadline. With
the clock held just past that deadline, the old implementation scanned
all clients at each check. Rechecking just the overdue client until it
unpins reduced the median cost per check from 8,360 ns to 12 ns. Five
batches of 10,000 checks ranged from 7,736–8,908 ns before and 12–13 ns
after. This isolates the registry check and excludes the socket, filesystem
and initial sweep. Repeat with `cargo test --release -p glidenfs --lib overdue_pin_sweep_cost -- --ignored --nocapture`.

The same low-rate [multiplexing exercise](#local-multiplexing-check) on
`1360fd85` completed all 256 and 1,024 cycles. The host was busy during
these runs. Compare these with earlier results to see why short local
measurements cannot decide a production performance claim.

| Sessions / volumes | Scheduled p50 / p95 / p99, µs | Peak RSS, KiB | Descriptors after disconnect |
| --- | ---: | ---: | ---: |
| 64 / 4 | 741 / 6,673 / 16,159 | 8,544 | 23 |
| 256 / 256 | 654 / 3,650 / 5,627 | 28,356 | 1,283 |

## Storage version comparison

The newer [GlideFS checkout](linux/persistent.md#repeating-with-glidefs-revision-457387d7)
recovered both dirty blocks after the interrupted second rotation. The
installed binary skipped both under the same emulation. Only the
checkout's debug build was exercised. Its native MinIO compatibility
probe refused startup. The opt-in adapter supplies conditional DELETE
for a single writer. This leaves production backend compatibility open.

With that adapter and an intact cache, `e2ddf2de` recovered CREATE,
FILE_SYNC and UNSTABLE followed by COMMIT on both servers, with and
without pre-draining the seed. The same six checks passed with
`e7112770` without pre-draining on a complete repeat after a fixture
startup timeout. These historical runs used journal replay and read-only
e2fsck exit status. Free-space summary discrepancies could still appear in
the logs. They predate the stricter recovery guest and diagnostic checks.

The [five-cut run](linux/persistent.md#nfs-acknowledgement-cuts) on
`1360fd85` passed all ten cases, without pre-draining the guest seed.
Both servers acknowledged CREATE, FILE_SYNC, COMMIT following a verified
UNSTABLE response, RENAME and REMOVE. Each trial recovered on a fresh
volume with the original cache. A separate Linux guest recovered a copy
of each image. Both REMOVE trials logged one orphan deletion. All ten
images passed read-only filesystem checks and the independent model.
All captured image and file digests were rechecked.

Earlier attempts included two MinIO port collisions and two REMOVE
failures per server when replaying only the journal. The former occurred
before requests were issued. The latter reproduced on both servers.
Mounting a copy of the original failed Linux disk in a fresh guest
completed ext4 orphan cleanup and cleared the discrepancy. The verifier
now requires the normal mount/unmount cycle on a copy and rejects
unexpected filesystem-check output even on zero exit status. This result
still depends on the single-writer conditional DELETE adapter and same-host
cache recovery.

## Protocol and storage follow-up

The release build `4cfe29b4fe06741e06bcfd9b5b47b8d3ce569fb7443e98bef8f466c16f2e3d27`
passed the [local loop](README.md) and [expanded profile](suite.md) on
2026-12-18 UTC. The frozen earlier release passed 70/107 against the same
selection. The newer build and Linux passed 107/107 with no skips, failures
or warnings. Of the 159 unrun upstream cases, 18 target v4.2. The remaining
141 and the other [protocol gaps](protocol.md) remain unproven.

Both normal and forced-revalidation mounts completed 11 ordered steps on
two guest clients. The two-volume test checked independent payloads and
rejected foreign handles, state and session IDs. Four wire iterations
covered 87 RPC exchanges and 20 cached replays. Only two response records
were byte-identical. The non-pNFS role differs from Linux's metadata server
role. The live conformance run covered conditional attributes and state ID
changes through open, upgrade, downgrade and close.

**This release lost an acknowledged file creation.** In the [persistent
recovery experiment](linux/persistent.md), FILE_SYNC and UNSTABLE followed
by COMMIT recovered the expected bytes. After a separate successful OPEN
CREATE and immediate GlideFS process death, the acknowledged entry was
absent after journal replay with the original cache. The reference recovered
it. A separate clean-cache teardown error was logged on a reference run.
The block-level experiment also lost acknowledged data after replacing
the cache without a completed drain. These failures preclude treating a
protocol pass as a persistence verdict.

## Namespace persistence and interrupted rotation

Release SHA-256 `c4a98accc5b919cbb1fd590d492a0062cf9fc6617dc7772513ee8bb66c9480d2`
stages new files, stores exclusive-create verifiers and syncs metadata.
The conditional-attribute, OPEN, stateid and exclusive-create profiles
passed on Linux and this executable. Both mount cache profiles passed.
The first expanded attempt timed out under heavy storage load and left
scratch entries. After increasing the functional deadline on both sides,
the complete rerun passed 107/107 on each server with no warnings or
skips. No performance inference follows from those timings.

Both [recovery profiles](linux/persistent.md) used GlideFS SHA-256
`2a0e29aa02c723ca47e2b4d78a97ffe829254bf105e6caf41aed4e282cac8d22`.
The client cut storage immediately after each operation's success reply.

| State before the first NFS operation | OPEN CREATE | FILE_SYNC | UNSTABLE then COMMIT |
| --- | --- | --- | --- |
| Initial filesystem synced | Linux recovered the entry. GlideNFS trial failed with an invalid recovered primary superblock. | Both recovered the bytes. Both logged daemon errors on teardown. | Both recovered the bytes and shut down cleanly. |
| Initial filesystem synced and GlideFS drained | Both recovered the entry. | Both recovered the bytes. | Both recovered the bytes. |

The second row passed all six storage and shutdown checks. The extra
drain happened **before** issuing NFS operations. A stable starting
filesystem narrows the test. Recovery while earlier changes are still
being uploaded remains required.

A raw NBD reproduction eliminated the VM, ext4 and NFS. With two
overlapping flush cycles, the installed GlideFS binary acknowledged a
256 KiB payload and retained it in the rotated cache file. On restart
with the original cache it skipped both dirty blocks and returned zeros.
This is a release blocker. Version strings alone cannot identify which
recovery implementation ran.

## Local multiplexing check

Release `e2ddf2de20009f512931b2b90a00052793b56e91aa8da58dd544122c83926895`
passed the local verification loop including 107/107 expanded cases against
Linux. It also passed the [load driver](README.md#local-multiplexing-exercise)
on loopback with a fresh tmpfs working directory, a soft descriptor limit
of 4,096 and one process. Each session got four scheduled cycles in four
seconds, following one warmup cycle. Each cycle includes six RPCs. No
failed sessions, errors or unissued cycles. All volume images matched.

| Sessions | Volumes | Completed cycles | Scheduled p50 / p95 / p99, µs | Server peak RSS, KiB | Open descriptors after clients left |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 4 | 256 | 523 / 700 / 763 | 8,376 | 23 |
| 256 | 256 | 1,024 | 495 / 656 / 955 | 28,200 | 1,283 |

The rates were intentionally low. This exercises concurrent live sessions
and volume routing with mostly staggered requests. The descriptor counts
include listeners, root handles and objects pinned by lookup. The 256-volume
test already exceeds a 1,024 descriptor limit. The measurements cannot
establish sustainable throughput, latency parity with Linux, noisy-neighbor
isolation or bounded resource use over time. The recovery results above
belong to different executables.

## Earlier release comparison

The [local loop](README.md) passed on candidate SHA-256
`d7e0470de88ceda5380c928acb2e77f559f43e890f81e4a8c28e33f40eb35ee3`.
GlideFS 1.0.1 had SHA-256
`2a0e29aa02c723ca47e2b4d78a97ffe829254bf105e6caf41aed4e282cac8d22`.

| Check | Result |
| --- | --- |
| RPC procedures | All four replies matched, including a fragmented tagged request. |
| Scripted NFSv4.1 | 87 RPC pairs, 20 replay checks, 352 compared fields and 10 independent directory observations agreed. Two replies matched literally. |
| Full 1 MiB sweep | The candidate matched two independent Linux runs for 5,127 RPC pairs including 1,280 cached replays. Each server passed 514 direct backing observations. All 256 aligned 4 KiB offsets were exercised. |
| Two volumes in one process | Same owner, UID and names, distinct data. Own writes, retries and reads passed. Foreign sessions, handles and state IDs were rejected in both directions. |
| Two Linux clients | Each cache profile passed 11 steps including lock exclusion, unlock, replacement, links, rename and cleanup. |
| Upstream | The pinned client passed all 15 selected cases against each server. 251 other registered cases were outside this profile. |
| Shared ext4 on GlideFS | Repeated both mount profiles with each server in its own guest backed by GlideFS NBD. All steps passed. After remote rename the default-cache client saw ENOENT after 29.81 s on GlideNFS and 29.69 s on Linux. Forced lookups saw it after 4 ms and 8 ms respectively. |

The server initially failed OPEN sequence advancement, two rename setups
and per-filesystem reclaim. The same upstream cases passed after implementing
those behaviors. A separate failing regression caught retained handles after
last unlink. The fix releases unlinked objects after the last open closes.

The storage runs used an in-memory object store and disposable cache.
An initial file-backed object store trial failed to drain. Some in-memory
runs logged canceled cache-flusher tasks when the disposable daemon exited.
Tests compared live bytes before shutdown. No results establish recovery or
persistence after power loss.

## Single-session performance

Each pair used two KVM guests with two vCPUs, 512 MiB, the same kernel,
ext4 and QEMU user networking. The raw images and caches were on tmpfs.
Each cycle performed a lookup hit, a miss, a 4 KiB read, an unstable 4 KiB
write, COMMIT and a verified 64 KiB read. Three fresh guest pairs per storage
path ran one warmup round followed by six alternating measured rounds of
128 cycles per side. The same candidate digest passed all comparisons.

| Backing | Server | Cycles/s | p50 ms | p99 ms |
| --- | --- | ---: | ---: | ---: |
| Raw image | Linux nfsd | 864 | 1.13 | 1.72 |
| Raw image | GlideNFS | 898 | 1.09 | 1.71 |
| GlideFS NBD | Linux nfsd | 650 | 1.46 | 3.72 |
| GlideFS NBD | GlideNFS | 709 | 1.36 | 2.11 |

Each column shows the median of 18 round statistics. Taking the median of
paired rate ratios instead gave +3.9% on raw images (12 wins) and +13.3%
on GlideFS (14 wins). The latter ranged from −23% to +63%. On GlideFS the
largest measured client-side costs for GlideNFS were the 64 KiB read
(678 μs) and COMMIT (363 μs), using medians of per-round means.

**No established performance winner.** The host was shared and heavily
loaded. The preceding build measured +4.8% on raw images and −3.1% on
GlideFS with the same method. The file-handle lifetime fix did not target
the timed workload. The sign reversal illustrates run-to-run variability.
These results include the client and virtual network and do not measure
multi-session throughput. Use the [paired commands](README.md#matched-guests-and-glidefs)
to repeat the comparison.

## Record reader

The release loopback experiment used six alternating pairs per size, one
connection, 1,000 warmups and 10,000 timed records per run. An 8 KiB reader
halved underlying read calls for 128 and 4,224 byte records. Median rates
changed by +1.1% and −1.4% respectively. The 65,664 byte case improved 8.5%
with similar read counts. Keep buffering provisionally. This test measures
record handling plus a four-byte acknowledgment. Run it explicitly with
`cargo test --release -p glidenfs --lib record_reads -- --ignored --nocapture`.

## Initial verifier calibration

These earlier results describe Linux controls and a separate performance prototype.

Debian 13 x86-64, KVM, Linux 6.12.74+deb13+1-amd64, disposable ext4, NFSv4.1 TCP, AUTH_SYS. The kernel SHA-256 was `7cea037020729ded30667b7002bdadd24ced6e4f93456f62ad2a3922d56b7cc3`. See [fixture settings](linux/README.md) and [how to repeat](README.md).

| Experiment | Observation |
| --- | --- |
| Two fresh Linux servers, four iterations each | Both validated 87 RPC pairs with 20 cached replays, 352 compared fields and 10 backing observations each. All compared events, fields and model bytes agreed. |
| Literal reply comparison of the same runs | Only 2 of 87 replies matched byte for byte. The first difference was in EXCHANGE_ID at offset 44. The exact comparison rejected the pair. |
| Longer Linux control, 32 iterations | Both validated 647 pairs, 160 cached replays and 66 backing observations each. Compared behavior agreed. |
| Full file sweep, 256 iterations | Both validated 5,127 pairs, 1,280 cached replays and 514 backing observations each. All 256 block offsets were exercised. Only 2 RPC replies were byte-identical. |
| Deliberate evidence errors | Rejected a duplicate, truncation, modified GETATTR size, failed LOOKUP result, COMMIT verifier, cached WRITE result, READ data, created file data and a stability downgrade applied to both original and replay. |
| Linux clients A and B | Both cache settings passed 11 ordered steps, including cross-kernel lock contention. Forced lookup returned ENOENT after 1 ms. Ordinary caching returned the prior file first and ENOENT after 29,711 ms. |
| Independent [pynfs profile](suite.md) | 15 selected cases of 266 registered passed on each fresh Linux guest. Historical Linux and Ganesha tables passed. A saved Ganesha run during grace with six failures and a zero exit code was rejected. |

The original mounted test required immediate ENOENT after a different client renamed a file. That assertion failed against Linux itself. The second client had renamed the file correctly and the first still opened the old name with the expected contents. The revised test preserves immediate absence with forced revalidation. Under ordinary caching it checks the first outcome, verifies bytes on every successful stale open and requires eventual absence. Timings vary by client and workload.

## Negative control

The earlier standalone Rust performance prototype had SHA-256 `dfa6b0e5e70838a6fe7489d314aaef804bd8785b645225061b20e21d46f659fa`. It is not required to run the verifier. The short script matched the 87 logical events, model bytes and direct backing observations. The comparison rejected **111 field differences**, including EXCHANGE_ID flags, channel limits, handle lengths, CLOSE state IDs and change indicators. Some fields such as maximum response size describe implementation choices. This count measures divergence from one Linux profile, not the number of protocol violations.

The full candidate task stopped at that difference. Invoking the remaining stages separately also failed. A real Linux client timed out before mount readiness. The upstream driver timed out with exit 124 before completing its selected cases. In both runs the prototype logged an RPC rejection with status 10036. These were setup failures, so no per-case or syscall success is credited to the prototype.
