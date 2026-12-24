# NFSv4.1 coverage and outstanding proofs

This is a source review of the trusted fixture. **Partial** means there is an implementation path with open obligations. **Absent** means there is no implementation for that behavior. **Conditional** means the obligation depends on a feature, role or negotiation. The [run log](results.md) records observations for specific builds. None of these labels establishes conformance.

## Current milestone — account for every RFC rule

Start with `mise run verify:requirements` and open `target/duvet/worklist.md`.
The [COMMIT audit](results.md#commit-channel-boundaries) has 1,227 extracted
rows, 1,187 without both links and 40 with both links. These
are source rows. Several can describe one rule, and one can describe many.

**Closing the four storage and verifier rows.** Plan from lane `commit-close`.

*Unique verifier (1270984).* An instance is one attachment of an export:
`Volume::new`, reached only from server startup, so a process start,
a restart and a re-attach each begin one. Recovery mode reserves exactly one
epoch per instance. [`epoch::reserve`](../crates/glidenfs/src/volume/epoch.rs)
publishes `epoch+1` (keyed record, both syncs) before the first request, and
the verifier is `(epoch << 40 | random start) ^ mask`. The random bits cover a
volume restored from an older copy, where the epoch repeats; that case is
chance (2^-39 per pair), tested by wirefx `restored`, not proved. Verus proves
checked advance, injectivity
and `later_instance_has_a_new_verifier` (any later epoch encodes differently,
no bound). Test `every_attachment_reserves_a_distinct_decodable_verifier`
decodes 64 consecutive attachments (with a zero start). Default (ephemeral) mode draws 64 random
bits per instance, so uniqueness there is probabilistic (n^2/2^65), not
proved. Do not close the row for ephemeral exports. Recommendation to the
lead: close it for recovery mode and record ephemeral mode as the stated
limit. **Decided (lead, accepted):** close it. `unique_decision` in
[evidence.py](duvet/evidence.py) requires `later_instance_has_a_new_verifier`
and the caller test on the same build plus three distinct starts in
restart.json, and the worklist row prints the stated limit.

*Loss without restart (1124102, 1268772).* Option (b). The only
events that can lose uncommitted data without a restart are a failed
durability barrier (fsync or syncfs error, including an error consumed once
by another descriptor) and the writeback error that fsync reports a single
time. [`finish_sync`](../crates/glidenfs/src/volume/writeback.rs) sets a
permanent export-wide fence on the first error. Every WRITE, COMMIT and every
state-changing operation checks `ready()` at dispatch, and WRITE and
COMMIT check it again before appending a verifier, so no WRITE or COMMIT on
any inode of the export returns a verifier after the event: the old one is
never confirmed and no new one is issued. Cache eviction cannot lose data
(the pending witness holds the descriptor), and detach/re-attach is a new
instance. RFC 8881 §18.3.3 requires the verifier to vary at an event that
may lose data so the client can detect the loss; its purpose is that the
client never sees a success that hides it. A fenced export returns IO to every
verifier-bearing reply, so the client keeps its dirty buffers, which is the
detection the text asks for, and the obligation to vary a value is met
vacuously because the old value is never returned again. This reading is
the least literal one: a stricter reading wants a changed value, which would
need an in-place recovery path the export does not have. Keep that absence
separate. Regression `fenced_export_returns_no_verifier_from_any_write_or_commit`
(three stability levels, dirty and clean inode, COMMIT) passes on current code
and goes red if any such path appends the verifier. The row stays open
open only until the recorder runs. **Decided (lead, accepted):** fail-closed
(b). `loss_decision` requires the fenced-export regression and the recorded
writeback-failure trial (GlideNFS IO on four fresh calls, same server digest)
on one build.

*Delayed error (1124853).* Linux nfsd FAILED in the other-descriptor trial
because a second descriptor consumed the one-shot writeback error, then COMMIT
returned success with the original verifier after the data was lost. §18.3.3
("must vary the value ... at each server event ... that may lead to a loss of
uncommitted data") and §18.32.3 ("will not destroy any data without changing
the value of writeverf") make that a Linux deviation: the RFC decides, not
the reference. Classify it "reference deviates; RFC decides". GlideNFS's
check is unchanged (IO on every call). **Decided (lead):** evidence.py now has
the resolved state (below). [`writeback_checks`](duvet/evidence.py) accepts
a Linux `FAILED` only with four `SameVerifier` outcomes, but
[`WRITEBACK_FAILURE`](duvet/evidence.py) is rendered under "Reference
discrepancies" as an open FAILED, and
[`commit_pilot.observations`](duvet/commit_pilot.py) writes `FAILED` into the
delayed row. It needed (1) a `deviations` table keyed by test name with the
RFC byte and section, checked against the recorded outcome, (2) the pilot
row to render "Reference deviates; RFC decides" only when that entry
matches exactly, and (3) the recorder exit to treat a matched deviation as
not-partial. Implemented as `commit_pilot.DEVIATIONS` and
`resolved_deviation`, with controls in `test_deviation.py`; it never turns a
GlideNFS failure into a pass.

*Cascading failures (26898).* One cut covers one loss point. Recording spec:
for each acknowledged-operation cut in `FileSync`, `Commit`, `RangeCommit`,
`Rename`, `Remove`, run every schedule from
`cascades(cuts, 2)` ([recovery.rs](../crates/verify/src/wire/recovery.rs),
currently 10 schedules per cut): a second and third kill inside GlideFS WAL
replay, between epoch staging and publication, and during the fresh guest's
ext4 journal replay, never moving to an earlier stage. After the last kill,
recover once uninterrupted and require the existing checks (superblock, e2fsck
-fn, directory and byte model, changed verifier, resend). Run on the
persistent GlideFS path with the dedicated cache disk and pre-drained and
default profiles, one volume per schedule, GlideNFS and Linux. Hardware
failures outside the medium are covered by the cache-disk write loss trial.
Hooks now exist (below). Still missing: the AWS runner executing the plan.

**Resume here.** The [773abf7 recording](results.md#partial-commit-recording-at-773abf7)
verified 32 of 39 server behaviors and reproduced an identical worklist
offline. The [cache writeback trial](results.md#cache-writeback-trial-at-7255253969526888)
is merged and its reader is revalidated, but the recorder integration has no
end-to-end run: do that in the next combined recording. Then close the seven
open behaviors listed there. Three are SEQUENCE slot rules shared with the
sessions audit. The [error columns and session grants](methodology.md#dead-sessions)
are separate for each peer.

The [two-client writeback trial](results.md#concurrent-writeback-on-two-clients)
observed IO during a pending sync on both servers. Linux still returned
success with the original verifier when the independent descriptor
encountered the error first. Record the [channel boundary changes](results.md#commit-channel-boundaries)
together, then test failures reaching the backing GlideFS path.
Keep the Linux difference and in-place verifier change open.
The nine remaining server behaviors cover cascading failure, verifier
uniqueness, loss without restart, delayed errors, request error placement,
both slot preservation rules, reply size accounting and the SEQUENCE
size exception.

Keep the [SelectedCommit](results.md#incomplete-commit-recording-at-f87e37b),
[BlockedCommit](results.md#incomplete-commit-recording-at-54181aa) and
[SuffixCommit](results.md#incomplete-commit-recording-at-0fee22f)
timeouts. On recurrence compare the cache guest's `CACHE_IO` samples
with the NFS guest's `COMMIT_IO` and sync events. The previous traces
cannot identify a cause.

The focused [ext4 return to service](results.md#returning-to-service-after-ext4-writeback-loss)
observed a changed verifier on the first COMMIT after remount. The
[dispatcher regression](../crates/glidenfs/src/nfs/tests.rs) checks the
same export after a barrier failure. An exact replay preserves the earlier
successful COMMIT and GETFH. The next serial stops at COMMIT with IO.

[Writeback](../crates/glidenfs/src/volume/writeback.rs) sets the failed
flag permanently. [Server startup](../crates/glidenfs/src/server.rs) is
the only production attachment path. The restart trial cannot establish
an in-place verifier change. Treat the absence
of an in-place recovery path separately from the obligation to detect
loss. If the blocked-sync timeout recurs, compare guest `COMMIT_IO`
markers against per-inode sync events. Preserve the three-second deadline.
The [saved-handle trial](results.md#saved-handle-after-last-link-removal)
reached STALE only at a fresh PUTFH. Keep STALE at COMMIT open.

The current worklist tracks 39 server behaviors including channel limits,
seven client passages and 19 possible COMMIT errors. Evidence for each
must name its production path, test and applicable proof on one build.
Re-run the combined profile on the candidate after focused fixes.

Retain the Linux writeback failure, [standalone timeouts](results.md#incomplete-standalone-timestamp-probes),
[earlier retry timeout](results.md#commit-retry-deadline-controls-at-b5ec4ba)
and open comparisons. Keep the pilot open until each applicable behavior
has passing evidence, all required proofs pass and every discrepancy is
resolved.

[COMMIT](#commit-obligations) has eleven paired source blocks. Check the [build profile](duvet/README.md#recording-a-build),
including [access and replay](#commit-permissions) and the
[eighteen storage trials](linux/persistent.md#commit-range-recovery).
The [first combined run](results.md#commit-range-recovery-and-write-at-bdbfa9d)
covers two ranges ending at EOF with a surviving cache disk.
Check the [WRITE matrix](#write-inputs-to-commit) in the profile.
The [reconnect case](methodology.md#commit-after-disconnect) covers
an unread reply after a visible effect. The [blocked case](methodology.md#commit-during-a-sync)
requires two observations of the same pending sync. The [three-instance test](restart.md#three-instance-recording)
checks observed verifier changes under simulated loss. The [two-writer
property](methodology.md#overlapping-write-visibility) checks visible bytes.
The [interior range](linux/persistent.md#commit-range-recovery)
crosses two writes with dirty bytes on either side. The [batch model](methodology.md#commit-batch-histories)
checks a bounded set of histories. Verus covers target classification and batch
selection given accurate inputs. Loss, replay and caller obligations remain open.

### After the COMMIT pilot

Start with FREE_STATEID (§18.38). Check that we can reuse
the workflow to recover a definition missed by keyword extraction.
Read the five other required definitions with no extracted rows alongside
their dependencies (TEST_STATEID, LOOKUP, PUTROOTFH, SAVEFH and RESTOREFH).

Prioritize sessions and replay, OPEN and CLOSE, WRITE and READ, locking,
then namespace operations. Sessions determine which requests can run
again. OPEN and CLOSE determine which state the data and lock operations
may use. Pull a dependency forward when it blocks a check. Keep an
independent pass in RFC order for omissions, including updates, XDR,
errata, unkeyed rules, the five repeated spans and 57 unmatched keywords.
Use the [operation inventory](operations.tsv) and [independent checks](#partial-paths-and-independent-acceptance-tests)
to catch gaps beyond keyword extraction.

### Coverage milestone

**Done means** every source row has an explicit disposition and every
applicable behavior has a precise RFC reference, production path,
independent check and passing [build evidence](duvet/README.md#recording-a-build),
including relevant proofs. Split compound obligations. Explain exclusions
from the standard and the server's actual capabilities. Keep refusal and
negotiation rules for unsupported features. Preserve duplicate locations
and point to the canonical rule. A missing test, failed run, stale proof
or unresolved discrepancy stays open.

Reproduce the full result on one identified release and verifier before
closing the milestone. The raw strict query also flags client-only and
non-protocol text. Keep its findings visible. Do not add server links to
make them disappear. Full conformance still requires all [266 upstream
dispositions](suite.md) and the remaining integration and recovery checks.

Commit and push each tested batch to `main`, verify the remote commit,
and update the resume point with the next open rule. Keep raw evidence
local and record reproducible results in [results.md](results.md).

## Reading the standard

The [Duvet audit](duvet/README.md) compares tables 16 and 17 in the
original XML with the operation inventory, including feature conditions
and references. It checks operation numbers and the XDR unions against
RFC 5662. Review [applicability](duvet/README.md#operation-inventory)
against the operation descriptions and retained errata.

Use [RFC 8881 §17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) for the [operation inventory](operations.tsv) and [RFC 5662](https://www.rfc-editor.org/rfc/rfc5662.html) for XDR. The printed tables have 38 required fore-channel operations, plus 12 optional, one recommended and five prohibited. The callback table is separate. Operation counts omit protocol rules and conditional obligations.

[RFC 8881 §1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-1.1) carries forward the updates on [versioning](https://www.rfc-editor.org/rfc/rfc8178.html) and [pNFS layouts](https://www.rfc-editor.org/rfc/rfc8434.html) from RFC 5661. Check the [RFC Editor record](https://www.rfc-editor.org/info/rfc8881) and [errata](https://www.rfc-editor.org/errata/rfc8881) when refreshing this map. Apply verified corrections [7324](https://www.rfc-editor.org/errata/eid7324) for `FH4_VOLATILE_ANY` and [7386](https://www.rfc-editor.org/errata/eid7386) permitting standalone DESTROY_CLIENTID. Treat reports still marked “Reported” as unresolved.

## Partial paths and independent acceptance tests

Run each case against isolated candidate and Linux nfsd fixtures. Keep the exact requests, replies, negotiated limits, build identity and an independent observation of the effect. Record the RFC verdict separately from agreement with Linux. These are test obligations, including cases beyond the [current loop](README.md).

| Area | Gap to close | Falsifiable check |
| --- | --- | --- |
| [Client identity and sessions](../crates/glidenfs/src/session.rs) | One fixture identity. Local tests exercise both directions. [Real principal transitions](identity.md) remain unproved. | [§§18.35–37](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.4) · Replace a pending ID. Change a confirmed verifier. The old session must work until successful confirmation, then return BADSESSION. Check old locks independently from another client. Retry CREATE_SESSION across standalone and sequenced forms and require the same result. |
| [Namespace and security discovery](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.14) | [Moves during eviction](#renaming-directories) cover one export under AUTH_SYS. Different parent security policies remain open. | Rename a directory across parents. LOOKUPP must reach the new parent and stop at the pseudoroot with NOENT. Check [SECINFO_NO_NAME](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.45) on both paths. PARENT requires a directory per [erratum 2299 on RFC 5661](https://www.rfc-editor.org/errata/eid2299). After success GETFH must return NOFILEHANDLE. |
| [Replay and size limits](../crates/glidenfs/src/nfs.rs) | [COMPOUND tests](../crates/glidenfs/src/nfs/tests.rs) check mutation boundaries, cached prefix replay and short reads. A second client witnesses RENAME before disconnect. Fresh connections replay both success and a cache size error. | [§2.10.6](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6) · Lose a cached RENAME reply, reconnect, retry and observe exactly one mutation. Repeat with a later oversized GETATTR. Preserve the successful prefix and cached error. Distinguish response and cache limits. On replay allow recomputation of SEQUENCE highest slot, target highest slot and status flags. |
| [OPEN share reservations](https://www.rfc-editor.org/rfc/rfc8881.html#section-9.7) | The [share scan](../crates/kernels/src/shares.rs) covers the supplied entries. Concurrent selection and publication remain outside the proof. | [Reproduce the derivation, proof and live test](methodology.md). The [results](results.md#open-share-reservations) cover base masks, coalescing and release on one existing file. |
| [Opens, locks and current state](../crates/glidenfs/src/volume.rs) | [Exclusive OPEN](../crates/glidenfs/src/volume/creation.rs) stores a verifier on the inode. Verify its survival after interruption. Exercise stateid sequence zero after an upgrade, lock ownership and special stateids. | [§16.2.3.1.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3.1.2) · OPEN A, SAVEFH, switch to B, RESTOREFH, READ with current stateid. Require A's bytes. [§18.16](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16) · Retry exclusive create outside the original slot. A matching verifier must recover the creation and a different one must fail with EXIST. |
| [Stateid lifetime](../crates/state/src/holding/stateid.rs) | Exercise parallel OPEN upgrades and [downgrade](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.18) under conflicting reservations. | After upgrading, use [TEST_STATEID](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.48) without a filehandle on the previous, current and all-zero stateids. Expect OLD_STATEID, OK and BAD_STATEID in order and overall success. Verify that another client can acquire access only after the corresponding denial is dropped. |
| [Attributes](../crates/glidenfs/src/volume/attrs.rs) | [One table](../crates/glidenfs/src/volume/attribute_table.rs) gives each attribute its number, direction, encoder and decoder. The bitmap names the [14 required attributes](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.6). [Change](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.1.4) uses per-inode generations. Cross-restart stability and concurrency need more coverage. | Compare GETATTR and READDIR before and after each of two rapid same-size overwrites, with a direct read between them. Check each change transition. Request set-only bits on GETATTR and get-only bits on SETATTR and require [INVAL](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.5). |
| [VERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.31) and [NVERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.15) | Compare typed values, including bitmaps with redundant zero words. A successful predicate retains the current filehandle. | Use independently encoded size and mode. On equality expect OK and SAME respectively. Change one field and expect NOT_SAME and OK. Check invalid [mode bits](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.4), rdattr_error and set-only attributes for INVAL, unsupported recommended attributes for ATTRNOTSUPP. Surround each predicate with visible effects. On error only the prefix may execute. |

[Uncached retries](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.3) retain NOTSUPP on prohibited v4.0 operations and OP_ILLEGAL for unknown operation numbers. The [operation tests](../crates/glidenfs/src/nfs/tests.rs) check original and retransmitted responses. Independent coverage of malformed and truncated argument streams remains incomplete.

## Hard links and file identity

Run `glidenfs-verify conformance "$CANDIDATE"`. The [wire check](../crates/verify/src/wire/conformance/links.rs)
uses a regular file in the seeded directory. It checks the saved source,
current directory and atomic directory change after [LINK](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.9).
Both names must yield the same handle on these exports. Repeating LINK
must fail with EXIST and leave the observed file metadata unchanged.
Removing the alias must leave the original handle usable.

GETATTR and READDIR request all 40 readable attributes advertised by this fixture
before, during and after the second name exists. Check identity, link
counts (1, 2, 1), [change](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.1.4)
and timestamps. Compare the candidate's responses with the local backing
inode and both names. Capacity and maxima have consistency or range checks,
not exhaustion tests. This covers one regular file under AUTH_SYS.
An unchanged change value at identical ctime across link counts is a
recorded Linux reference failure. The command continues to run the
candidate and reports the discrepancy in the verdict even on exit zero.
Any such collision fails the candidate.

The [server](../crates/glidenfs/src/volume/namespace.rs) rejects a
directory source with ISDIR. Across the pseudoroot boundary it returns
XDEV for [LINK](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.9.4)
and [RENAME](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.26.4).
Linux returns ROFS on the tested paths through its read-only pseudoroot.
Both errors appear in the [operation error table](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2).
Require XDEV from GlideNFS because the two fsids differ.

## Renaming directories

[RFC 8881 §18.26.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.26.3)
specifies EXIST when a file replaces a directory, a directory replaces a
file or the destination directory is nonempty. The [operation error table](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
lists NOTDIR and NOTEMPTY for RENAME generally, but omits ISDIR. Use
the specific rule for these three replacements. Linux returns ISDIR,
NOTDIR and NOTEMPTY respectively. Require EXIST from GlideNFS on the
original and replay. Verify that the operation stops the compound and
that all five handles, names and change values survive. A file used as
either parent still yields NOTDIR. REMOVE of a nonempty directory
still yields NOTEMPTY.

The [three-client checks](README.md#moving-directories-between-parents)
overlap LOOKUPP with RENAME of a subtree. The first move replaces an
empty directory. Its old handle must give STALE on both fixtures. Check
both change_info results against GETATTR, then current and saved handles
against the destination and source. During the move allow either parent.
After the reply, [LOOKUPP](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.14)
from the original leaf must follow the moved directory, its new parent,
d000, v000 and the pseudoroot, then return NOENT. Check the same boundary
with [SECINFO_NO_NAME(PARENT)](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.45)
and check consumption of the current handle and restoration of the saved one.

While the first two replies are unread, a third session checks 32
unrelated names against their original handles, follows the leaf handle
up one level and checks the 32 names again. The ordinary runs establish
overlap at the clients. A separate guest run delays the writer as the
successful rename syscall returns. During the delay another server thread
must close the leaf, reopen it at the new path, traverse `..` from that
descriptor to the moved directory and close it again. Require all four
events within 100 ms of syscall entry and the writer's destination
fsync at least 150 ms after entry. No server hooks are involved.

After each move the local fixture witnesses eviction of the entire
subtree, reopens it from the leaf handle and evicts the parent while both
descendants remain resident. Alternate LOOKUPP and security discovery
as the first traversal of the missing parent. The test observes descriptor
state through procfs and checks both inode numbers and the old path.
The trace covers one controlled ordering. Other interleavings and changes
of security policy remain unverified.

## Exclusive creation

Run `glidenfs-verify conformance "$CANDIDATE"` and the paired
[`live_ext4_operations` test](README.md). The
[wire checks](../crates/verify/src/wire/conformance/exclusive.rs)
use nonpersistent sessions on ordinary exports. For EXCLUSIVE4_1,
[RFC 8881 §18.16.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.3)
requires INVAL for any attribute outside suppattr_exclcreat. Test
both time setters and bits 127 and 128 mixed with a valid mode. Vary
the opaque list length for the unassigned bits. GETFH must not execute,
the name must remain absent and the directory change must hold on both
attempts. A fifth zero word is valid padding. The
[decoder](../crates/glidenfs/src/volume/attrs.rs) checks the whole
mask before parsing values. A truncated mask still yields BADXDR.

Check EXCLUSIVE4, mode alone and all four advertised EXCLUSIVE4_1
attributes with sizes 0 and 37. Compare OPEN attrset with the requested
attributes plus the fields used for the verifier per
[§18.16.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.4).
Linux reports access and modification times. GlideNFS uses a private
extended attribute. Both choices are permitted. Inspect the created
file through LOOKUP, GETATTR and an independent stat of the backing
inode. Check both cached retransmission and a fresh sequence after
CLOSE. A changed verifier must yield EXIST without modifying the file.

After the retry, restore both timestamps in a separate compound, write
and read a 4096-byte block and close the file. Linux now returns EXIST
for the original verifier. Its timestamp fields were overwritten.
GlideNFS must still recognize the verifier, report the original mask
and return all 4096 bytes without reapplying the creation size.

The tested Linux reference created files for bits 127 and 128 when the
values contained only mode. It returned BADXDR with an extra value word.
It acknowledged size 37 while creating an empty file, then set its size
on the fresh retry. The [Linux 6.12 OPEN implementation](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4proc.c#L314-L349)
sets verifier timestamps on creation and processes attributes again
on an EXCLUSIVE4_1 match. Record the mask and size discrepancies as
reference failures. Allow a Linux retry with explicit size to advance
change only with a later metadata timestamp on the same inode.
GlideNFS must preserve both and apply the initial size immediately.

### Permission changes during exclusive creation

The [two-client check](../crates/verify/src/wire/conformance/exclusive.rs)
uses separate sessions and the same effective owner. A creates a file
with EXCLUSIVE4_1, write access and mode 0200. B sets mode 0000.
Resending the original slot and sequence must reproduce A's OPEN result
without undoing B's chmod. A closes the open before fresh attempts.
Changing the verifier must yield EXIST at both 0000 and 0200.

[RFC 8881 §18.16.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.4)
distinguishes verifier matching and authorization. A new request must
return ACCESS for unauthorized reads or writes. The GlideNFS export
enforces current permissions on every fresh open. Require ACCESS for
a new WRITE open at 0000 and a READ open at 0200, even with a matching
verifier. Require a successful WRITE open at 0200. Write 4096 bytes,
restore read permission and verify all bytes through a new open.
Inspect ACCESS, GETATTR and the backing inode between attempts.

The Linux fixture returned OK for both fresh matching OPENs despite
the narrower ACCESS masks. Its [matching verifier path](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4proc.c#L304-L322)
marks the file as created, which enables
[owner override](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4proc.c#L444-L449).
[RFC 8881 §6](https://www.rfc-editor.org/rfc/rfc8881.html#section-6)
recognizes owner override. Record this policy difference. These probes
close the additional Linux opens without using them for data access.

Run `cargo test --locked -p glidenfs exclusive_` as an unprivileged
user to exercise both exclusive creation modes across fresh volume
instances, legacy records, conflicting records and large name lists.
See the [storage constraints](../ARCHITECTURE.md#exclusive-creation)
for older records. Fresh volume instances do not simulate a crash.
Interruption during publication, persistent GlideFS recovery and
different authenticated principals remain open.

### Two-client exclusive OPEN schedules

The [Stateright model](../crates/verify/src/wire/conformance/exclusive/orders.rs)
starts after A creates an empty file with EXCLUSIVE4_1, mode 0200 and
write access. A and B have separate client IDs, sessions and TCP
connections under one effective UID. Each history uses a new file.

| Client | Actions in program order |
| --- | --- |
| A | Replay creation, CLOSE, fresh exclusive OPEN, replay that OPEN |
| B | SETATTR mode 0000, SETATTR mode 0600 |

Keep the full history so exploration preserves distinct paths to the
same permissions. B can occupy any two of six positions. A requests
read or write access with a matching or changed verifier, giving 60
histories. Run the same sorted histories against both guests.

* For fresh requests apply [§18.16.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.4).
  A changed verifier yields EXIST. A match uses the current permissions
  and the [documented Linux owner override](#permission-changes-during-exclusive-creation).
* For [slot replays](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6),
  validate SEQUENCE separately and compare the remaining results byte
  for byte, including denials. B's intervening chmod cannot change them.
* After each action B checks GETATTR and ACCESS. Compare file ID, size,
  mode, ownership and link count with the guest's stat. Require change to
  advance on chmod and stable metadata otherwise. Avoid data I/O because
  the Linux reference uses file timestamps to store the verifier.

These histories order completed requests. They leave simultaneous
execution, different principals and crashes to separate tests.

## Setting timestamps

The [wire test](../crates/verify/src/wire/conformance/times.rs) checks
both [settime4 choices](https://www.rfc-editor.org/rfc/rfc8881.html#section-3.3.3).
Require [cansettime](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.2.2)
and both set-only attributes in supported_attrs. Use SETATTR for
[access](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.2.38) and
[modification](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.2.44)
times. The two fields carry distinct values, including half a second
before the epoch. Check the applied bitmap, GETATTR, VERIFY, NVERIFY,
change and replay on a file, directory, symlink, FIFO and Unix socket.
The symlink target must stay unchanged. Compare the regular file with
its local inode when available. For single-field updates, check the
omitted value. Both Linux fixtures use the same filesystem clock for
server-supplied times and ctime. That equality is a fixture expectation.

After a valid access time, supply an invalid modification time.
Require INVAL for a billion nanoseconds and BADXDR for an unknown
discriminant or a truncated client time. Both servers reject these
requests before any mutation, including on replay. A fresh GETATTR
must agree. The [implementation](../crates/glidenfs/src/volume/namespace.rs)
rejects both setters on CREATE and OPEN. Filesystem-specific date limits,
precision loss, alternate credentials and delegated writes remain open.

## Resizing files

Run the [wire sequence](../crates/verify/src/wire/conformance/resize.rs)
with `glidenfs-verify conformance "$CANDIDATE"` and
[live_ext4_operations](README.md). [SETATTR](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.30)
uses a read/write OPEN stateid. The test shrinks a patterned block, extends
through a block boundary, truncates to zero and extends again. Check the
applied mode, size and modification time bitmap, exact requested mtime
after truncation, current handle, bytes and EOF, fileid,
GETATTR and READDIR change, and local backing metadata and contents.
Replay the cached compound. Repeat the old [VERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.31)
guard in a fresh sequence and require NOT_SAME before SETATTR. This
checks sequential behavior. It does not establish isolation between
operations against a concurrent writer.

* [Server size checks](../crates/glidenfs/src/volume/namespace.rs)
  reject a read-only OPEN with OPENMODE and sizes above
  [maxfilesize](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.2.17)
  with [FBIG](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.4.4).
  Check the empty result bitmap, unchanged change value and absence
  of the trailing GETFH. For [GUARDED4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16)
  require no new name or directory change on GlideNFS. Linux returned
  FBIG but left an empty file. Observe it before cleaning up.
* For directories and symlinks, the [SETATTR error list](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
  permits WRONG_TYPE. Linux returned ISDIR and SYMLINK respectively,
  outside that list. For mode alone Linux acknowledged the change on a
  symlink but returned the old mode. GlideNFS returns ATTRNOTSUPP with
  an empty bitmap. Verify mode and link text and check the target.
* The [limit](../crates/glidenfs/src/volume/attrs.rs) follows
  [Linux ext4_max_size](https://github.com/torvalds/linux/blob/v6.12/fs/ext4/super.c#L3178-L3220)
  for the fixture format with extents and huge_file enabled. Other
  formats sharing the ext4 magic, including legacy non-extent files,
  are unverified. The signed offset fallback was tested on tmpfs only.
  Run `cargo test --locked -p glidenfs maximum_matches_backing_offset_limit`
  with TMPDIR on each target filesystem. Seeking checks the kernel bound
  without allocating a large file. A seek cannot prove a maximum-size
  allocation will succeed.

## Attribute direction and bitmap length

[RFC 8881 §3.3.7](https://www.rfc-editor.org/rfc/rfc8881.html#section-3.3.7)
uses a counted bitmap. [The decoder](../crates/glidenfs/src/volume/attrs.rs)
borrows words beyond the first four from the request. GETATTR and READDIR
omit unknown requested fields. Comparisons and writes distinguish padding
from additional set bits. An incomplete bitmap is BADXDR. The server
tests also check comparison of bitmap-valued attributes and rejection of
an unsupported extension in a SETATTR containing a mode change.

The [wire checks](../crates/verify/src/wire/conformance/attributes.rs)
send five words with either padding or attribute 128 in the last word.
GETATTR and READDIR must return only the requested file type and preserve
the current filehandle. For READDIR check both regular files, cookies and
EOF. VERIFY and NVERIFY compare type with four trailing zero words.
The [Linux READDIR decoder](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4xdr.c#L1192-L1210)
returned BADXDR in both five-word cases. Its GETATTR, VERIFY and NVERIFY
accepted padding.

[§5.5](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.5) requires
INVAL for a direction error. [§5.7](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.7)
marks time_access_set, time_modify_set, layout_hint, retention_set,
retentevt_set and mode_set_masked as write-only. On GETATTR and READDIR,
GlideNFS rejects all six. Linux rejects the first two and omits the other
four with success. Both reject SETATTR of type with an empty attrsset.
The server tests check get-only fields individually. These results do
not establish all attribute values or interactions between attributes.

### Conditional updates within a compound

The [two-client check](../crates/verify/src/wire/conformance/special/compounds.rs)
starts each case with a file owned by the caller at mode 0600. In one
[COMPOUND](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3),
change to 0400, read the metadata, evaluate the operation under test,
change to 0700 and return the handle. The two permission changes make
the execution order visible. A comparison against 0600 matches only
before the first SETATTR.

| Operation in the middle | Expected result | Mode seen by a second client |
| --- | --- | --- |
| [VERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.31) of type and 0400, [NVERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.15) of type and 0600 | OK and original handle | 0700 |
| VERIFY of type and 0600 | NOT_SAME | 0400 |
| NVERIFY of type and 0400 | SAME | 0400 |
| Either comparison with rdattr_error or time_access_set | INVAL | 0400 |
| Either comparison with unadvertised mimetype | ATTRNOTSUPP | 0400 |
| SETATTR of type and mode | INVAL with empty attrsset | 0400 |
| PUTFH of parent then OPEN for writing | ACCESS | 0400 |

On failure require the exact metadata from the first GETATTR and
termination at the failing operation. A separate session restores 0600
before the sender retries with a fresh XID. Require the same results
after SEQUENCE and unchanged fileid, mode and change value on the second
client. Check the candidate inode directly in the host run. These tests
order the clients explicitly. They do not require compound atomicity.

### Masked mode errors

Neither fixture advertises attribute 74. A valid SETATTR requesting it
alone returns ATTRNOTSUPP. The [parser](../crates/glidenfs/src/volume/namespace.rs)
rejects the combinations prohibited by
[§6.2.5](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.5)
with INVAL. The [wire tests](../crates/verify/src/wire/conformance/special/modes.rs)
check directory CREATE, OPEN with UNCHECKED4, GUARDED4 and EXCLUSIVE4_1,
SETATTR combining mode and mode_set_masked, and an undefined bit in
either word, including a value bit outside the mask. VERIFY and NVERIFY
also require INVAL for this set-only field under §§18.31 and 18.15.
Require an empty SETATTR result bitmap on failure and no changes to
names or parent metadata. Linux returned ATTRNOTSUPP throughout. Record
the disagreement for invalid requests separately from the valid refusal.
The tests cover refusal behavior only.

## Namespace and security discovery

The [paired client](../crates/verify/src/wire/conformance/namespace.rs)
checks distinct filesystem IDs and handles across the v000 mount, then
requires LOOKUPP to restore the original pseudoroot. It checks PUTPUBFH
and PUTROOTFH agree on this export. With no saved handle, RESTOREFH
must return NOFILEHANDLE under [§18.27](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.27).
Linux returned the [superseded RESTOREFH error](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.16.4).

The [volume operations](../crates/glidenfs/src/volume.rs) return a single
AUTH_SYS flavor on the test export. The client tests SECINFO and both
SECINFO_NO_NAME styles. Success consumes the current handle but leaves a
saved handle usable. The tests require NOENT above the root and NOTDIR
for a regular file with PARENT. For a symlink the [error table](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
permits SYMLINK for LOOKUPP but excludes it for SECINFO_NO_NAME.
GlideNFS returns NOTDIR for the latter. Linux returned SYMLINK for both.
These tests do not exercise changes in security policy between exports.

GETATTR reports maxname 255. For LOOKUP and SECINFO a missing 255-byte
component returns NOENT. A complete 256-byte component returns
[NAMETOOLONG](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.7.3).
The server checks the filesystem limit after decoding the unbounded XDR
string. An incomplete component still returns BADXDR.

## UTF-8 tags and component names

The [pinned pynfs cases](suite.md#utf-8-cases) expect INVAL for every
[vector](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/environment.py#L334-L363).
Only 23 of 24 are malformed under [RFC 3629 §4](https://www.rfc-editor.org/rfc/rfc3629.html#section-4).
Vector eight, `EF BF BE`, encodes U+FFFE. This noncharacter belongs to
[RFC 3454 table C.4](https://www.rfc-editor.org/rfc/rfc3454.html#appendix-C.4).
[RFC 8881 §14.1.5](https://www.rfc-editor.org/rfc/rfc8881.html#section-14.1.5)
recommends excluding C.5 and C.6 from case-sensitive output. It does
not exclude C.4. Accept U+FFFE in this profile. A server that disallows
the character has a BADCHAR case under [§14.5](https://www.rfc-editor.org/rfc/rfc8881.html#section-14.5).
That section says servers should return INVAL for malformed encodings.
These checks define the current GlideNFS policy.

* **COMP3.** The tag is a protocol string. Apply
  [§16.2.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3)
  and [Table 15](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.4).
  Give an unsupported minor version precedence. For v4.1, return
  INVAL with zero results for malformed tags before admitting any
  operation. Echo the original bytes. Expect OK for an empty COMPOUND
  with a valid tag. Check a nonempty request too, including the absence
  of side effects and reuse of the unconsumed session sequence number.
* **RNM8 and RNM9.** Preserve byte names on ext4 so clients can still
  address existing objects. This deliberately departs from the UTF-8-only
  recommendation in [§14.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-14.4).
  [Attribute 76](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.2.11)
  is unadvertised. Never claim UTF-8-only support for this behavior.
  Require NOENT and unchanged entries for an absent source. With an
  existing source, require successful [RENAME](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.26)
  in both directions, exact name bytes and preserved object identity.

Keep upstream failures, Linux agreement and these acceptance checks separate.
The [raw probes](../crates/verify/src/wire/utf8.rs) exercise files and
directories. Each directory operation checks READDIR and a guest
observation of the backing name and inode. The
[RFC record](https://www.rfc-editor.org/rfc/rfc8881.json)
and [verified errata](https://www.rfc-editor.org/rfc/inline-errata/rfc8881.html)
show no published change to these rules. The
[internationalization proposal](https://datatracker.ietf.org/doc/draft-ietf-nfsv4-internationalization/)
remains a draft.

## Directory continuation

[READDIR §18.23.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.23.3)
requires NOT_SAME when the directory verifier has gone stale. The
[local TCP test](README.md#full-slots-and-paginated-directories) checks
continuation after RENAME separately from BAD_COOKIE for reserved
cookies 1 and 2. The server validates ordinal cookies against the current
listing. The [two-client ext4 test](../crates/verify/src/wire/pagination/mutation.rs)
keeps a cursor across CREATE, 16 alternating renames and REMOVE. GlideNFS
must reject each old generation. Linux ext4 uses a zero verifier and
accepts continuation. Check that the unchanged names appear exactly once
across the two pages and allow a moved name to cross the cursor. With an
altered verifier on an issued cookie, Linux echoes it and GlideNFS returns
NOT_SAME. Both reject cookies 1 and 2. For UINT64_MAX the fixture expects
INVAL from Linux and BAD_COOKIE from GlideNFS. Both appear in the
[READDIR error table](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2).

For a nonempty directory, §18.23.3 requires TOOSMALL when maxcount
cannot hold one entry. Check each byte limit through the first exact
fit, including the verifier, XDR padding and list trailer. At 16–31
bytes Linux instead reports REP_TOO_BIG_TO_CACHE with caching enabled
and REP_TOO_BIG otherwise. Keep this as a reference failure. This is
consistent with the [Linux v6.12 encoder](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4xdr.c#L4235-L4265)
subtracting the 16-byte overhead again in an unsigned comparison and the
[session error mapping](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4xdr.c#L5429-L5435).

The overlapping requests test whole listings before or after a single
rename. They do not force simultaneous execution inside the server.
The directory change counter is volatile. Restart, migration and more
general concurrent mutations remain open.

## Connections and session lifetime

CREATE_SESSION caps the forechannel operation and slot counts at 16.
Available [replay space](../crates/glidenfs/src/session/space.rs) can
reduce the latter further. [§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
requires preserving both client-offered backchannel counts. The server uses callback
slot zero for [slot recalls](README.md#returning-slots-under-pressure). The [capacity probe](README.md#replay-capacity)
checks a cached NOSPC when no full slot fits and separate client records
on the same export. [§18.36.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.4)
requires preserving the incumbent on failed replacement. Tests exercise
busy and undersized replacements, failed cleanup, and space returned on
the final drop of an expired session.

The [channel check](../crates/glidenfs/src/session.rs) rejects backchannel
offers below one operation, 96 request bytes or 76 reply bytes with
TOOSMALL. These are local minima for a single AUTH_NONE CB_SEQUENCE,
including RPC headers. A slot recall needs additional space.
The CREATE_SESSION cache is independent of the enclosing SEQUENCE slot.
In [§18.36.4 phase 2](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.4)
the server recognizes a retry by the client record and CREATE_SESSION
sequence even if the enclosing COMPOUND changes. GlideNFS follows that
ordering for failed channel negotiation. See the [CSESS29 discrepancy](results.md#create_session-channel-negotiation).

[Local COMPOUND tests](../crates/glidenfs/src/nfs/tests.rs) require a
connection associated with the target for both forms of DESTROY_SESSION
per [§18.37.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.37.3).
The fixture uses CONN_NOT_BOUND_TO_SESSION for a known unbound target,
consistent with the DSESS9001 expectation. A missing session returns
BADSESSION. Tests cover binding by an SP4_NONE SEQUENCE and its replay,
explicit binding in both directions, repeated binds, rejection of incompatible
direction changes and destruction of a backchannel target via a sibling
forechannel. For a new connection the server selects FORE for FORE_OR_BOTH
and BOTH for BACK_OR_BOTH under [§18.34.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.34.3).

## Lease and callback state

[Lease tracking](../crates/glidenfs/src/session/lease.rs) uses a monotonic clock shared by a client's sessions. [Lifecycle tests](../crates/glidenfs/src/session/lifecycle.rs) cross the deadline with two pending replies and exercise invalidation. The [lease profile](suite.md) tests expiry with a real clock. Still exercise live renewals during long operations, lost replies, repeated churn and reclaim after restart.

[BACKCHANNEL_CTL](../crates/glidenfs/src/session/callback.rs) stores one security choice and callback program per session. The fixture bounds the offer at 16 alternatives. An unknown RPCSEC_GSS handle returns NOENT. [§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3) keeps CB_PATH_DOWN set on every SEQUENCE response until a callback path exists. This includes cached replies. The [live client](README.md#callback-probes) checks this across sessions and after disconnects.

For [CB_NULL](https://www.rfc-editor.org/rfc/rfc8881.html#section-19.1)
the server sends callback version 1. The prose in [§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
says 4. Version 1 matches the [published XDR](https://www.rfc-editor.org/rfc/rfc5662.html#section-2),
[Linux nfsd](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4callback.c#L876-L890)
and pinned CSESS21. AUTH_NONE and AUTH_SYS are supported. A valid
[AUTH_SHORT verifier](https://www.rfc-editor.org/rfc/rfc5531.html#appendix-A)
can confirm AUTH_SYS, but the server never reuses the shorthand.

## CREATE and special inodes

[RFC 8881 §18.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.4.3)
requires the new object to become the current filehandle and the
reply to identify attributes actually set. [§15.1.4.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.4.1)
defines BADTYPE for unsupported and inappropriate object types.
CREATE permits directories, symlinks, FIFOs and unbound Unix socket
inodes. Block and character device creation returns BADTYPE. The
[guest checks](suite.md#creating-and-renaming-special-files) verify a
cross-directory rename for each non-directory type, including the
exact absolute link text. The [signed replay check](kerberos.md)
reads the type and mode from the new filehandle before retrying the
same slot.

### Device metadata

The [device check](suite.md#independent-device-checks) verifies rejection
of both device kinds by CREATE, including replay, an unchanged directory
change attribute and absence of a new name. It then checks successful
[RENAME](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.26.3)
and replay in both directions using preexisting inodes. A second client
checks both names, stable handles and file IDs, parent change_info and
GETATTR against READDIR. For [rawdev](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.2.31),
VERIFY and NVERIFY compare major 1 and minor 2, then change each word
independently. Check that a failed comparison stops before GETFH.

### File ownership and sticky directories

[RFC 8881 §5.9](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.9)
allows numeric identities where there is no name translation. The
[server](../crates/glidenfs/src/volume/namespace.rs) rejects noncanonical
IDs and the POSIX sentinel with BADOWNER. The [guest test](../crates/verify/src/wire/conformance/namespace/owners.rs)
matches GETATTR, READDIR, VERIFY and NVERIFY against the numeric UID/GID
and mode seeded by [guest init](linux/init). Two separate clients run as
1000:1000. Compare [ACCESS](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.1)
to anonymous READ and a fresh write OPEN. These modes exercise the
[selection of permission bits](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.4).

| Entry | UID:GID | Mode | Applicable bits | READ | Write OPEN |
| --- | --- | --- | --- | --- | --- |
| owner | 1000:37 | 0466 | owner | OK | ACCESS |
| group | 1111:1000 | 0646 | group | OK | ACCESS |
| other | 1111:37 | 0660 | other | ACCESS | ACCESS |
| public | 123456:234567 | 0604 | other | OK | ACCESS |

The parent is 1111:37 with mode 1777. Require PERM for removal of a
foreign file, moving it and replacing it with an owned file. Check the
same errors on replay, unchanged entries and change values, successful
rename of the owned file and removal of a new owned file. The guest
checks bytes, inode numbers, link counts, modes and ownership. A setgid
parent at 1000:37 also passes its group to a directory and nested file.

The fixture forbids transfers. Require PERM and empty attrsset for
SETATTR trying to claim another owner's file or group. On owned
objects repeat the assigned IDs successfully, then combine a mode change
with a forbidden transfer and check neither takes effect.
[§18.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.4.3)
requires PERM for unauthorized assignments during CREATE and OPEN.
Linux acknowledges UID 1111 or GID 37 on the ordinary test parent yet
stores 1000:1000. Record a reference failure for each combination.
Check both the returned bitmap and actual inode. GlideNFS must reject
all four requests without publishing a name.

This leaves [authenticated multi-user mapping](identity.md), domain
translation and alternate mount policies such as grpid unverified.
A restrictive umask requiring corrective chmod may also affect inherited
setgid when the caller lacks group membership.

### Mode updates on pinned inodes

The [mode checks](../crates/verify/src/wire/conformance/special/modes.rs)
create a sticky directory (01700) and a file (01640) using CREATE and
OPEN. Change only the sticky bit on the file and vary write permission
on the directory. Check applied bitmaps, stable fileids, changing metadata,
GETATTR, READDIR, VERIFY, NVERIFY and the host candidate's backing inodes.
The owner must see ACCESS denied for removal at 01500 and 0500, including
on replay, and succeed at 01700. This sequence uses the same owner.
The [foreign inode cases](#file-ownership-and-sticky-directories) run
separately.
The [parser](../crates/glidenfs/src/volume/namespace.rs) preserves sticky
and filters both set-ID bits. Its unit test covers every combination of
the twelve defined bits. The wire checks do not qualify set-ID semantics.

[RFC 8881 §6.2.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.4)
requires INVAL for undefined bits. Test bits 12 and 31 separately on
CREATE, OPEN, SETATTR, VERIFY and NVERIFY. Match the defined bits for
comparisons and request a different mode for SETATTR. Require compound
termination, an empty SETATTR result bitmap, replay of failed mutations
and unchanged names and directory metadata. The pinned Linux reference
instead creates both objects and updates the directory using the low
bits. It returns NOT_SAME for VERIFY and OK for NVERIFY. Record a
reference failure and check the resulting modes before cleanup. GlideNFS
must still reject every request.

The [SETATTR check](../crates/verify/src/wire/conformance/special.rs)
creates a FIFO, renames it and reuses the old name for a Unix socket.
For each handle, require mode 0600 → 0000 → 0640, a changed
[change attribute](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.1.4),
stable identity and the exact applied bitmap under replay. Both fixtures
reject a mixed size and mode update with WRONG_TYPE and an empty bitmap.
Require unchanged metadata in this case. In general the protocol permits
partial updates with an accurate result bitmap. Check a fresh GETATTR and
the candidate's backing inode. The regular-file ACCESS sequence also
requires the owner to be able to restore mode 0600 from 0000.
See [RFC 8881 §18.30](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.30).

The [implementation](../crates/glidenfs/src/volume/namespace.rs) keeps
the existing metadata descriptor pinned across chmod. It never reopens
FIFOs or sockets for data. An ordinary file can use fsync after restoring
access. Where no syncable descriptor is available, syncfs covers the
export's filesystem, which can include unrelated writes on a shared disk.
The ext4 guest test isolates this cost. Neither run simulates power loss.

## Write stability

[§18.32.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.32.3)
allows a server to return stronger stability than requested. The server
returns FILE_SYNC when it cannot retain an independent error-tracking
descriptor for a nonempty unstable write. COMMIT covers the full file
even for a subrange. A [delayed writeback test](linux/README.md#delayed-writeback)
requires the error to survive a retry and a fresh COMMIT. The failing
export cannot issue fresh write successes under its current verifier.
A new instance generates a new verifier. [§18.3.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3)
requires a change when uncommitted data might have been lost. The
[local loss tests](restart.md#loss-of-uncommitted-writes) check a
wire client's stable retry and a Linux kernel's automatic resend of
two ranges during fsync. Both simulate loss on the same ext4 inode.

The [shared-file cuts](linux/persistent.md#shared-volume-recovery)
check persistence after the first successful whole-file COMMIT and
after all 16 successful replies. Every WRITE finishes before COMMIT
starts. The [bounded test](../crates/glidenfs/src/volume/writeback/tests.rs)
also moves a write and a hard link across the sync boundary. A waiting
caller may rely on a completed batch only if it covers the observed
changes. The test checks which batch was used. The disk cuts check
the recovered bytes with the GlideFS cache disk retained.

### COMMIT obligations

**Lead decisions, lane `commit-close-2`.**

1. *Unique verifier, accepted.* Recovery mode is proved without bound
   (`later_instance_has_a_new_verifier`, epoch counter reserved once per
   attachment, durable before the first request). Random mode draws 64 bits,
   so the row closes with the stated limit: collision probability about
   n^2/2^65 over n instances, the same approach as a boot-time verifier. We
   accept it because RFC 8881 §18.32.3 asks for uniqueness between instances
   and no finite-state server without a persistent counter can prove it.
   Evidence decision: `verified["unique"]` needs the lemma and
   `every_attachment_reserves_a_distinct_decodable_verifier` on one build and
   prints the limit.
2. *Loss without restart, accepted as fail-closed.* After a failed barrier or
   a consumed writeback error the export returns IO to every later WRITE and
   COMMIT, so no COMMIT succeeds with the old verifier and the client learns
   of the loss. RFC 8881 §18.3.3 requires the verifier to vary at an event
   that may lose data so the client can detect the loss; the old value is
   never confirmed again, which gives the client the same information. The
   absence of an in-place recovery path stays a separate item. Evidence
   decision: `verified["loss"]` needs `fenced_export_returns_no_verifier_from_any_write_or_commit`
   and the recorded candidate writeback trial on one build.
3. *Reference deviation, resolved state.* Linux returned the original verifier
   after the other descriptor consumed the error. The row reads "Reference
   deviates; RFC decides" only when (a) the GlideNFS trial passes with IO on
   all four calls, (b) the Linux capture and its four `SameVerifier` outcomes
   are in the same run, and (c) the table cites §18.3.3 and §18.32.3. Any
   missing condition leaves the open FAILED text. We accept this because the
   RFC, not the reference, defines conformance, and the controls keep a
   GlideNFS failure open.
4. *Cascading power loss, hooks.* [`fault.rs`](../crates/glidenfs/src/volume/disk/durable/fault.rs)
   has two points, `attach` (the backing store replays its log) and
   `epoch-staged` (between staging and publishing the next epoch).
   They compile to an empty function without the `fixture` cargo feature.
   With it, `GLIDENFS_FAULT=<point>=kill|stall:<ready-file>|error` selects the
   action. Runner spec per schedule in `cascades(cuts, 2)`: start the server
   with `fixture` and the stage's plan; for `DaemonReplay` kill the
   GlideFS daemon while the server stalls at `attach` (wait for the ready
   file); for `EpochReservation` use `epoch-staged=stall`, wait for the ready
   file and SIGKILL the server; for `JournalReplay` kill the guest while it
   mounts. Restart without the plan after the last kill, recover once, and run
   the existing checks. Unit tests: `a_kill_between_staging_and_publication_never_repeats_a_verifier`
   and the plan parser test.

[§18.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3)
yielded no native keyword rows. Duvet now tracks all 14 source blocks.
Lines below refer to the original RFC before errata. The
[worklist](duvet/README.md#automatic-worklist) uses corrected byte offsets.
Closure requires reproducible evidence from the identified build. “Paired” means exact source links only.

[Files::commit](../crates/glidenfs/src/volume/writeback.rs) requests
whole-file sync even for a range. Compare [paired cases](../crates/verify/src/wire/conformance/commit.rs)
and [wire observations](results.md#commit-wire-profile-at-f61f130) with the separate
[storage cuts](linux/persistent.md). Cache readback cannot establish persistence.

All three unpaired §18.3 blocks concern client memory management and recovery.
For example, one recovered interior range can supply the byte observations
for 1123785, 1125539, 1125762 and 1126457. It leaves the zero-count case,
metadata checks and client decisions separate.

| Byte | §18.3 lines | Disposition and checks |
| --- | --- | --- |
| 1123092 | 21517–21 | Server, paired. Consume exactly 12 bytes for offset4 and count4 on the current file. A whole-file flush need not distinguish their values. Test each field boundary, a following operation, and wrong or missing FH. |
| 1123244 | 21525–27 | Server, paired. Check exactly one verifier4 on success. |
| 1123314 | 21529–34 | Server, paired. Status selects the result arm. No payload on failure. Also check COMPOUND termination before GETFH. |
| 1123474 | 21538–42 | Server, paired. Flush previously unstable data for the [selected file](methodology.md#one-selected-file-with-two-dirty-files), including another client's writes. Check recovered bytes. |
| 1123785 | 21544–48 | Server, paired for range behavior. Start at the supplied offset, including zero. Count bounds the requested bytes. Zero count extends through EOF. Extra bytes may persist. |
| 1124102 | 21550–59 | Server, paired for restart. Return a verifier on success and change it on each possible loss, including non-restart loss. Client compares the two values because it owns the buffers. |
| 1124770 | 21561 | Server, paired. Preserve the current FH on success. [Check GETFH with distinct saved handles](methodology.md#commit-with-a-saved-filehandle). |
| 1124853 | 21565–74 | Server, paired for clean sync. Synchronize dirty data and metadata. Expect success even after background sync in the absence of errors. Observe [delayed storage errors](methodology.md#delayed-writeback-evidence) separately from successful flushes. |
| 1125539 | 21576–79 | Server, paired for range behavior. Support range flush as above. Client buffer reclamation explains its use. |
| 1125762 | 21581–90 | Server, paired for range behavior. Whole-file flush for (0, 0), otherwise cover the requested extent. Both require associated metadata before success. Nothing dirty is valid, including after loss. |
| 1126457 | 21592–21605 | Mixed, paired for the server's range behavior. Range, metadata, status and verifier repeat the server rules above. Reuse and close policies belong to the client that manages the buffers. |
| 1127384 | 21607–14 | Client. Retain dirty buffers after an UNSTABLE4 result until a successful COMMIT with the expected verifier or a rewrite returning DATA_SYNC4 or FILE_SYNC4. |
| 1127898 | 21616–29 | Client. A verifier change on WRITE or COMMIT calls for resending all uncommitted buffers. Use FILE_SYNC4 for a single buffer or repeated mismatches. Multiple buffers can use UNSTABLE4 followed by COMMIT. |
| 1128863 | 21631–33 | Client. The same guidance applies to page and buffer caches. Neither is controlled by this server. |

**Server verifier.** [§18.32.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.32.3)
lines 24924–28 (byte 1268772) prohibit discarding unstable data without
changing the verifier. Track this unkeyed clause alongside 1124102 for
both restart and non-restart loss. Lines 24964–73 (byte 1270984) require one verifier within an instance
and uniqueness across instances. Check both separately. The
[three-instance test](restart.md#three-instance-recording) rejects
reuse including A→B→A. Recovery exports now reserve a persistent counter
under the [server contract](restart.md#server-contract). Ephemeral
exports still draw a random verifier on each attachment.
Check [verifier scope](methodology.md#commit-verifier-scope) and loss without restart. A fenced export
must never acknowledge fresh data under a verifier that could hide loss.
The [late completion test](../crates/glidenfs/src/volume/writeback/tests.rs)
covers empty, flushing and already-covered commits. After a failure on
another inode, even a successful direct sync on a new descriptor must
leave the export fenced. Check new COMMITs on both inodes and all three
WRITE stability levels. This exercises fresh calls only.

**Client recovery.** Byte 1271128 and lines 25019–30 assign recovery of
old-verifier UNSTABLE4 results to the client. The [two mounted loss
cases](restart.md#linux-resend-recording) check the observable sequence
for bytes 1124102, 1127384 and 1127898. They cover a COMMIT mismatch and
two available buffers. Single-buffer recovery, repeated mismatches, a
WRITE mismatch and actual eviction decisions remain separate.
For an UNSTABLE4 request returning DATA_SYNC4 or UNSTABLE4, expect a
later COMMIT for outstanding data or metadata unless the client fails
(24975–81). A DATA_SYNC4 result lets the client release the data buffer
even if metadata remains outstanding.

**Client ordering.** Without an OPEN delegation, stabilize modified data
before CLOSE on a file opened for writing (§10.3.1, 9657–59, 9690–99).
Before releasing a WRITE_LT lock, stabilize the modified bytes in that
range using synchronous writes or WRITE followed by COMMIT (§10.3.2,
9733–38, 9752–57).

The [independent decoder](duvet/commit_wire.py) binds each special
file to its CREATE reply and checks GETATTR(type) in the same compound
as COMMIT. Errors must stop execution before GETFH. Short calls end
immediately after 0, 4 or 8 bytes of arguments. Both fixtures expect
operation-level BADXDR and replay. [§15.1.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.1.1)
also allows an RPC rejection when a server parses the entire call first.
The largest regular-file offset is 2⁶⁴ − 2 under
[§3.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-3.1).
Test it with count 1 and count 0. Test maximum count at offset zero.
All ones for both fields is a separate robustness observation outside
that offset domain. Its success on these peers sets no general requirement.

#### WRITE inputs to COMMIT

[§18.32.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.32.1)
defines three values of stable_how4. [§15.1.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.1.1)
covers invalid enumerations. With a valid OPEN and filehandle, both
fixtures report BADXDR for values 3 and 0xffffffff. A server that
pre-parses may reject the RPC. Check the failing opcode and absence
of a GETFH result, then compare bytes, change, size, fileid, maxfilesize,
mode and time_modify. The independent reader decodes this discriminator
as a signed XDR integer only in these two negative cases.

The [audit](duvet/audit.py) checks both published XDR declarations
and generates the six [allowed pairs](fixtures/write-stability.in) from
[Table 20](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.32.3).
Test the Rust verifier on all nine pairs. Exercise each request level on
both peers with zero bytes beyond EOF and one byte at offset zero.
Check unchanged attributes for the former and read back the latter.
Follow the same write verifier into COMMIT. The permit fallback has a
separate Rust test. These checks cannot establish durability.

**Server durability.** Test recovery before any later COMMIT, including
overlapping writes and stronger replies (24911–28, 24942–57).
[Erratum 6308](https://www.rfc-editor.org/errata/eid6308), verified, reads the
floor as the level requested, not the level committed.

| WRITE result | Required by the time the server replies |
| --- | --- |
| FILE_SYNC4 | Written data and all filesystem metadata are stable. |
| DATA_SYNC4 | Written data and enough metadata to retrieve it are stable. |
| UNSTABLE4 | No deadline for eventual flush. The server cannot discard data without changing the verifier. |

A server that commits every WRITE to stable storage should report
FILE_SYNC4 (25035–42). Stable storage must survive repeated power failures,
hardware failures and repeated software crashes and restarts. Failure of
the storage module itself is excluded (25008–17). The [range cuts](linux/persistent.md#commit-range-recovery)
retain the cache disk and MinIO.

**Further WRITE checks.** Check permissions even for zero bytes and
require count zero on success. Check that unchanged contents, including
zero-length writes, normally preserve change and time_modify. After a
partial write the server should report the actual count and the client
sends the remainder (24901–09, 24937–40, 24995–25006). The [Hegel test](methodology.md#overlapping-write-visibility) follows
successful WRITE and COMMIT separately with GETFH. WRITE’s handle rule
at 24991 is separate from COMMIT at 21561. Paired WRITE wire coverage
of that rule remains open.

Validate OPEN and LOCK stateids. Anonymous writes must respect share
denials and applicable locks, including with an all-ones stateid
(24930–35, 24983–89). With mandatory locking, another owner's conflicting
lock requires LOCKED. The client checks for its own conflicting read lock.
If present, report the error to the application. Otherwise, try LOCK before
retrying WRITE and LOCKU after success (25053–76). If another client has
a delegation, recall it and wait for return or revocation even for a
special stateid (25078–87).

#### COMMIT permissions

COMMIT has no open stateid. [§15.1.6.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.6.1)
and table 12 allow ACCESS. [§6.3.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.3.1.1)
describes owner override as an implementation choice. GlideNFS, as the Linux
fixture, accepts the owner's COMMIT at mode 0400; anyone else needs current
write permission, asked of the kernel as that user at every fresh COMMIT. Only
a regular file is committed. An external chmod can race after the check. An
existing OPEN or another client's pending write grants no such right (the one
exception is the open that made its file read-only). A cached retry returns the
prior result.

A user who does not own the file can see an access error on fsync or close
after revocation, even when SETATTR already drained the writes. External
chmod can leave the pending descriptor live until authorized sync or drain.
[The regression](../crates/glidenfs/src/volume/writeback/tests.rs) forces
a sync error on that descriptor and checks that denial preserves the error.
This adds a transient open on the dirty path. Its cost is unmeasured.
The single-identity fixture does not demonstrate cross-principal enforcement.

Run `CANDIDATE=/absolute/path/to/glidenfs cargo test --locked -p glidenfs-verify --bin glidenfs-verify fixture::paired::live_ext4_commit_access -- --exact --ignored --nocapture`.
The [driver](../crates/verify/src/wire/conformance/commit_access.rs)
uses two sessions on each peer and ten independent guest stat samples.
It checks a clean file and writes through a real OPEN before each change.
The non-owner case sets a different owner and mode 0666 before OPEN.
Require an UNSTABLE reply, test an observer SETATTR separately from
a local chmod, and replay a cached result after the next mode change.
Restore permissions before the fresh successful COMMIT and readback.

These same-connection duplicates exercise cached responses. [§2.10.6.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.2)
requires the requester to wait for a disconnect before retrying.
In the [separate reconnect case](methodology.md#commit-after-disconnect),
a second client observes the RENAME following COMMIT. The requester
disconnects without reading the reply and retries on the same session.
The [blocked sync](methodology.md#commit-during-a-sync) is separate.
Reconnect after a permission change remains open.

The [decoder](duvet/commit_wire.py) checks both histories against the guest
observations, owner and file IDs, status arms, payloads, stateids and
verifiers. The driver establishes order across connections. Only the
driver checks the final session teardown. The guest readback cannot
establish survival after a crash.

#### Callback flags on COMMIT retries

A successful SEQUENCE carries its own status even when a later operation
fails. Under [§2.10.6.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.1)
the cached identity includes session, slot and sequence ID. A server
can recompute the status flags. Check whether the path state actually
changed. [§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3)
distinguishes client-wide CB_PATH_DOWN (0x1) from the session-specific
flag (0x200). Once set, the former should persist until a backchannel
becomes available on some session for that client. Loss of the last
path and never having requested one are distinct situations.

In the [reconnect fixture](methodology.md#commit-after-disconnect)
SP4_NONE permits the new forechannel connection to bind implicitly
through SEQUENCE under [§2.10.3.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.3.1).
This alone creates no callback path. No comparison with the first
response is possible when the client discarded it. For duplicates
where both responses exist, report a 1→0 change without a corresponding
path transition separately from the COMMIT result. Do not generalize
an exact flag mask from the fixture to sessions with other conditions.

#### COMMIT error review

[Table 12](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
and [Table 14](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.4)
allow 19 errors. Their conditions determine which can occur. The [5a299eb recording](results.md#commit-recording-at-5a299eb)
has eleven distinct errors directly at COMMIT. Check the successful prefix, failing opcode,
empty error arm and absence of later results. A SEQUENCE or PUTFH failure
leaves COMMIT unexecuted.

| Direct result | Where observed and remaining scope |
| --- | --- |
| NOFILEHANDLE (10020) | COMMIT immediately after SEQUENCE, without a current handle. |
| ISDIR (21) | COMMIT after PUTFH of a directory or PUTROOTFH. |
| SYMLINK (10029) | COMMIT after GETATTR confirms a symlink. |
| WRONG_TYPE (10083) | COMMIT after GETATTR confirms a FIFO or socket. More specific type errors take precedence. |
| BADXDR (10036) | COMMIT ends after 0, 4 or 8 argument bytes. Both peers return the operation error. A pre-parser may reject the RPC (§15.1.1.1). |
| ACCESS (13) | [COMMIT after PUTFH](#commit-permissions) on clean and previously written files. Check reconnect across revocation and distinct principals. |
| IO (5) | [Delayed writeback](results.md#commit-delayed-writeback-at-706fc8b) returned IO on GlideNFS through retries and a fresh call. A second export in the same server completed WRITE, COMMIT and READ. Linux returned success with the original verifier after loss when another descriptor saw the error first. [During a pending sync](results.md#partial-commit-recording-at-72b6c4b), both peers returned IO. Linux changed its verifier on fresh COMMITs. |
| OP_NOT_IN_SESSION (10071) | The [last two writer calls](../crates/verify/src/wire/conformance/commit.rs) start with COMMIT (37, 601), alone and then before GETFH. Require this error before any handle check (§18.46.3). |
| REP_TOO_BIG (10066) | Response size can fail at SEQUENCE or later. A SEQUENCE error reporting REP_TOO_BIG may itself exceed the grant. The [loopback property](methodology.md#commit-reply-limits) checks fit and overflow at COMMIT (§2.10.6.4). Check the [sync trace](methodology.md#linux-and-glidenfs-at-the-same-reply-boundaries) on rejection. |
| REP_TOO_BIG_TO_CACHE (10067) | With cachethis true, exceed the cache limit at COMMIT while fitting the response limit. The [property](methodology.md#commit-reply-limits) checks cached replay of the successful prefix and error (§2.10.6.4). The [guest trace](methodology.md#linux-and-glidenfs-at-the-same-reply-boundaries) includes equal grants. §2.10.6.4 gives no explicit tie precedence. Reconnect remains open. |
| RETRY_UNCACHED_REP (10068) | The [reconnect case](methodology.md#uncached-commit-after-reconnect) reached COMMIT after successful SEQUENCE on both peers. Check reuse after a second disconnect. |

The [wire decoder](duvet/commit_wire.py) checks the first six results and
both first-position COMMITs. The [writeback reader](duvet/commit_writeback.py)
checks the delayed IO case. The [budget reader](duvet/commit_budget.py)
checks both reply-size errors. Only terminal opcode 5 counts here.
The following cases remain open or depend on negotiated features.

| Other permitted error | Failing operation and remaining check |
| --- | --- |
| DEADSESSION (10078) | Only for dead persistent sessions. New calls fail at SEQUENCE. On retry, COMMIT can fail if it follows the persisted prefix as the first unprocessed operation (§18.46.4). Check the [actual grants and caller proof](methodology.md#dead-sessions) for each build. |
| REQ_TOO_BIG (10065) | GlideNFS checks the full RPC size before the slot changes. SEQUENCE rejection preserves both the sequence ID and the cached reply. See the [crossing-operation SHOULD](methodology.md#commit-input-boundaries). A later failure, including at COMMIT, advances the slot sequence (§2.10.6.4). |
| TOO_MANY_OPS (10070) | GlideNFS checks the operation count at SEQUENCE. Test the negotiated maximum and one above it with COMMIT in the request (§18.36.3). |
| STALE (70) | Existing [directory replacement checks](../crates/verify/src/wire/conformance/namespace/moves.rs) fail at PUTFH. After last-link REMOVE, both servers accepted COMMIT on the restored handle. Only a fresh PUTFH returned STALE. Direct COMMIT status remains open. |
| FHEXPIRED (10014) | With FH4_VOLATILE_ANY, check expiry for a surviving object after restart (§4.2.3). Distinguish rejection at PUTFH from expiry at COMMIT. |
| MOVED (10019) | Conditional on a filesystem absent or inaccessible at this address. If COMMIT returns MOVED, check required fs_locations support (§11.3). |
| DELAY (10008) | Induce transient resource exhaustion at COMMIT reopen. Retry with a different slot or sequence. DELAY at SEQUENCE instead retains both (§15.1.1.3). |
| SERVERFAULT (10006) | Exercise an unmapped storage status at COMMIT before fencing and check recovery on a fresh call. |

[RFC 8178 §8.2](https://www.rfc-editor.org/rfc/rfc8178.html#section-8.2)
byte 46516 requires errors valid for the operation and minor version in use.
The audit resolves both tables against RFC 5662 and regenerates
[the 19 statuses](fixtures/commit-errors.in). The
[finite test](../crates/kernels/tests/commit.rs) checks the
[COMMIT storage mapping](../crates/kernels/src/commit.rs) against that set.
Verus covers all 32-bit input statuses. A fenced export returns IO.
Otherwise the mapping preserves eight storage statuses, converts PERM to
ACCESS and maps remaining statuses to SERVERFAULT. The earlier
[OS error conversion](../crates/glidenfs/src/volume.rs) maps named Linux
errors to NFS status numbers. ESTALE maps to STALE. ECOMM maps to the
default IO even on hosts where its errno equals NFS STALE. The named
[conversion tests](../crates/glidenfs/src/volume/writeback/tests.rs)
cover both rustix and std errors before COMMIT filters the result.
These are local decisions. Neither a STALE result on a fresh PUTFH nor
a constructed ESTALE error counts as STALE on the wire at COMMIT.
The [dispatcher test](../crates/glidenfs/src/nfs/tests.rs) supplies a
single reopen failure after a real UNSTABLE WRITE. ESTALE, ECOMM, EMFILE
and EROFS must produce STALE, IO, DELAY and SERVERFAULT respectively at
COMMIT. Require a status-only arm with no trailing GETFH. The cached
error survives restoration. A new attempt with the next serial must
return the WRITE verifier and original handle and clear the pending
write. This test supplies the errno before reopen in a test-only build.
The worklist reports it separately from live observations.

Decoding, budget and missing handle errors bypass the storage mapping.
The [ordered caller test](../crates/glidenfs/src/volume/writeback/tests.rs)
admits a COMMIT, forces another inode on the export to fail a sync
and then completes the admitted COMMIT. Require IO for a clean sync,
a pending batch and a batch covered by a predecessor. This tests a
failure published before completion. A failure published after the
last fence check and before encoding the verifier is outside the test.
The proof assumes the correct fence state. Kernel writeback, fence
publication and the choice of error for each condition remain open.

#### Conditional COMMIT behavior

The [independent decoder](duvet/commit_wire.py) checks USE_NON_PNFS for
GlideNFS and USE_PNFS_MDS for this Linux fixture. Neither client acquired
a layout. These calls establish no layout or feature-refusal coverage.

* **Client routing.** With a file layout, send COMMIT for data-server
  writes to the corresponding data server when NFL4_UFLG_COMMIT_THRU_MDS
  is false and to the metadata server when true. Check dense-layout offsets
  and compare the metadata server's verifier with every WRITE verifier
  (§13.7, 16963–17025).
* **Server duties.** With that flag true, all data servers for the layout
  and the metadata server must agree on the verifier and coordinate changes
  on possible loss (16993–17005). For writes through the metadata server,
  ensure stable data and storage-device visibility on synchronous WRITE
  or COMMIT. If that cannot be guaranteed, recall layouts before replying
  to WRITE (§12.5.7, 15663–79).
* **Filesystem transitions.** Clients treat verifiers from different
  write-verifier classes as unequal even when the bytes match
  (§11.11.6, 12180–92).

## Partial restart recovery

The [restart tests](restart.md) exercise saved handles, lost sessions,
[OPEN reclaim](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16),
LOCK reclaim, exclusion, early completion, grace expiry and repeated
server crashes. The default listener still rejects all reclaims.
The opt-in mode records eligible clients as described in
[§8.4.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.4).
Two Kerberos principals on separate exports have passed the independent
wire recovery test. [Two Linux kernels](kerberos.md#signed-recovery-after-loss-of-both-vms)
also exercise reclaim with a shared machine principal. The
[reboot cases](suite.md) check recovery on GlideNFS and Linux independently.
Exact claim validation, lost-reply races, concurrent expiration and
crashes during publication of recovery state still need evidence.
The [double crash](linux/persistent.md#losing-both-vms-with-the-cache-disk-intact)
keeps both clients mounted and restores the original cache disk.
Verify recovery after device failure, object-only failover and automatic
retransmission during an actual persistent-storage outage separately.

## Absent requirements

* **Callbacks.** Servers [must support a backchannel](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.3) even when a client declines it. The [pressure tests](README.md#returning-slots-under-pressure) exercise CB_COMPOUND, reconnect replay and [CB_RECALL_SLOT](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.8.3). Test prolonged disconnection, protected RPCs and additional callback errors. The table labels CB_SEQUENCE optional, but [§20.9.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.9.3) requires it first and exactly once in every CB_COMPOUND. See also [verified erratum 6015 on RFC 5661](https://www.rfc-editor.org/errata/eid6015).
* **Full identity and authorization.** The [default fixture](../crates/glidenfs/src/rpc.rs) accepts AUTH_SYS with a fixed export identity and allows AUTH_NONE only for NULL. The [integrity fixture](kerberos.md) covers a subset of [RPCSEC_GSS and Kerberos](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.2.1.1.1.2.1) with one granted principal per export. A Linux client mounted with krb5i and GSS Proxy. krb5 and krb5p are implemented and tested in process against libgssapi (`rpc::krb5i::tests`) but not yet with a Linux client. Still exercise callback protection and multiple identities on the same export. Check ACCESS and actual reads and writes under the same permission model.

## Conditional behavior

* [SET_SSV](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.47) is required. SP4_NONE alone leaves the SSV mechanism absent. A sequenced SET_SSV on the current SP4_NONE session returns INVAL per [§18.47.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.47.3). [Unsigned EXCHANGE_ID offers](protection.md) are rejected before client registration. Authenticated state protection, SSV negotiation and update are still missing.
* With a nonpersistent reply cache, [Table 18](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16) requires EXCLUSIVE4_1 and, on a non-pNFS server, EXCLUSIVE4 as well.

### Optional operation refusals

The [conformance client](../crates/verify/src/wire/conformance/optional.rs)
checks [EXCHANGE_ID roles](https://www.rfc-editor.org/rfc/rfc8881.html#section-13.1)
and [layout attributes](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.12).
GlideNFS advertises NON_PNFS and omits layout attributes. The Linux
fixture advertises MDS, returns two empty layout type lists and supplies a
layout block size. Both report named_attr false.

GlideNFS returns [NOTSUPP](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.1.5)
through the [volume dispatcher](../crates/glidenfs/src/volume.rs) for each
operation below. The client checks the opcode, error, completed count
and absence of the trailing GETFH after failure. Linux expectations describe
this kernel and export. They do not define acceptable GlideNFS errors.

| Operation | Linux observation |
| --- | --- |
| DELEGPURGE, OPENATTR, GETDEVICELIST, WANT_DELEGATION | NOTSUPP |
| DELEGRETURN | BAD_STATEID for the OPEN stateid |
| GET_DIR_DELEGATION | OK with GDD4_UNAVAIL, no future signal and unchanged GETFH |
| GETDEVICEINFO | NOENT for the unknown device |
| LAYOUTGET | LAYOUTUNAVAILABLE |
| LAYOUTCOMMIT, LAYOUTRETURN | LAYOUTUNAVAILABLE, absent from the [valid error table](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2) for these two operations |

The file layout probe uses a real OPEN stateid. It cannot exercise a
successful delegation return or layout commit without a grant. The Linux
[layout handlers](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4proc.c#L2204-L2305)
check layout support before processing those requests. An independent
negative control rejects mixed roles and every stray layout attribute.

The same client sends OPEN_CONFIRM, RENEW, SETCLIENTID,
SETCLIENTID_CONFIRM and RELEASE_LOCKOWNER in separate COMPOUNDs
with a valid filehandle. [§8.8](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.8)
prohibits all five. GlideNFS returns NOTSUPP for each and stops before
GETFH. Linux does the same except for RENEW with client ID zero,
which returned STALE_CLIENTID. [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
permits only NOTSUPP for RENEW.
