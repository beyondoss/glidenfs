# Proving an NFS decision

Keep two claims separate. A proof can establish that code follows a rule even
when the rule is wrong. A test can observe the right answer while missing
other paths through the code.

## Does the rule capture the standard?

Run the [Duvet source audit](duvet/README.md) before extending a proof.
Inspect its unmatched text and XML alongside the linked requirements.
For example, the share algorithm below needs explicit entries because
it has no RFC 2119 keywords.

Start with the applicable paragraphs, updates, verified errata and XDR.
Identify the inputs, prior state, allowed outcomes and effects on failure.
When the RFC supplies a table or algorithm, derive expected results from
pinned source and compare regenerated data byte for byte. Document every
syntax repair and every interpretation of prose. Derive test expectations
independently of the implementation and check for missing dimensions.

For a finite domain, count the combinations independently. For histories,
use Stateright to explore enabled actions and record the bounds. Determinism
of traversal says nothing about missing actions. Learn from the behavior
of other servers, but keep reference deviations separate from RFC verdicts.

Group cases by observable effect. A single COMMIT followed by GETFH
can check verifier encoding, handle preservation and a recovered range
for several paragraphs. Keep the assertion and outcome for each behavior.
Use separate images when one action could hide another failure. Two
COMMITs on a file before the same crash could both appear to pass because
one flushed the entire file. Exercise the readers with saved captures
during development, then record the related cases together on a fresh
build. Only evidence that matches that build belongs in its worklist.

## What can be generated?

Extract wire constants, finite input domains and published algorithms
from pinned sources. Compare regenerated cases byte for byte. For a
reviewed transition table, mechanical translation to Verus predicates
and case splits is possible. Keep an independent check of the translation.
A generator that produces both implementation and expected answers can
make the same mistake twice.

The share matrix is generated today. The Rust contracts and invariants
are written by hand. [Verus](https://verus-lang.github.io/verus/guide/)
checks the code against those contracts. Review the premises, including
which opens are visible, what survives restart and which interleavings
the model permits. Repeating a proof does not validate those choices.

## Does production enforce the rule?

Put the decision in the Rust that actually executes. Use Verus to prove
its contract. For a state transition, prove the initial relation, preservation
through each step, rejection behavior and the final result. Exercise those
same functions against the independent expectations. Keep the wire client
free of production decision code.

Name what remains outside the proof. Exercise those boundaries on the same
build with independent clients, Linux nfsd and backing observations. Check
the next operation after an error. For durability and recovery use persistent
GlideFS and actual restarts. Break a rule privately and check that the
intended tests fail for the expected reason. Record build identities,
commands, discrepancies and limits in [results](results.md).

### Overlapping WRITE visibility

Use [Hegel](../crates/glidenfs/tests/properties/commit.rs) for variable
offsets, lengths, stability levels and ranges. Run the property alone with
a larger budget using

```sh
HEGEL_TEST_CASES=2000 cargo test --locked -p glidenfs --features krb5i,fixture --test properties commit::overlapping_writes_preserve_bytes -- --exact
```

The [generator](../crates/glidenfs/tests/properties/generators/mod.rs) starts
with a sparse extension across byte 4096. The other client overwrites
a proper subset, retaining bytes on both sides. Alternate up to four
additional writes, then issue a zero-length WRITE beyond EOF.
Use distinct client IDs and sessions and one shared filehandle. Require
full counts for these small local writes, the [Table 20 pairs](fixtures/write-stability.in),
one verifier and a matching GETFH immediately after each WRITE and COMMIT.
After each operation the other client reads the entire file in chunks.
Compare every byte and EOF with a vector updated independently from
the request data. Finish with a whole-file COMMIT before CLOSE.

The test runs the Rust server over loopback. It checks sequential visibility.
The fixed seed and engine record make failures easier to reproduce. The
generated histories do not exhaust all inputs. Use Stateright for batch
ordering and real storage cuts for persistence. Neither a correct read
nor a reported stability level establishes which bytes reached storage.

### COMMIT with a saved filehandle

Enumerate all six ordered pairs of distinct handles from the two regular
files and their directory. Save the first, select the second, and try
COMMIT both before and after RESTOREFH. Include GETFH after COMMIT.
On a direct success, also restore and read the saved handle. Replay
every request with a new XID. Require eight successes with the WRITE
verifier and four ISDIR results ending at COMMIT on each peer.

The [independent decoder](duvet/commit_wire.py) binds both PUTFHs to
the setup handles. Check the CREATE_SESSION grant matching each session.
The COMMIT window requires at least eight operations for the writer and
four for the observer. Count the entire request, including operations
suppressed by an error. Lower each grant independently by one from
these minima and require the decoder to reject the capture for that
reason. Compare selection, ranges, error arms, result count,
current handle and restored handle against the entire matrix. Directory
cases distinguish the two targets by status. Two regular files could
both return success even if the wrong inode was synced. Keep that
storage question separate from handle preservation.

The [Rust caller test](../crates/glidenfs/src/volume/writeback/tests.rs)
uses two distinct open files. Leave a pending write on the saved file,
then COMMIT the current file both with and without pending writes.
Compare node identity, GETFH and current stateid before and after each
COMMIT. CLOSE with the special current stateid must retire only the
current grant. Check both grants with TEST_STATEID. After RESTOREFH
require the saved file and its own stateid. Read its bytes, COMMIT,
CLOSE with the special current stateid and check retirement again.
Only the selected file may lose its pending witness. The test also
requires Files::commit to accept a shared reference. In the current
representation, safe Rust prevents this method from replacing the
handle fields or modifying the opaque ID bytes. This depends on those
fields remaining free of interior mutability. The outer dispatcher
has mutable access and is covered by tests, including the wire checks.

### COMMIT success payload

[append_verifier](../crates/kernels/src/commit.rs) receives a fixed
eight-byte array. Verus requires the final vector to equal the old
prefix concatenated with that array. Replace the append argument in
a disposable copy with `&[0; 8]`. Require the equality check to fail.
The [Rust test](../crates/kernels/tests/commit.rs) also checks distinct
prefixes and byte patterns. The caller must supply the volume verifier
and reserve room for the next operation. Recheck the result union,
the following GETFH or error, and [exact fits](#commit-reply-limits)
on the wire. This decision covers successful encoding only.
The requirements on verifier lifetime at 1124102 and flushing at
1126457 remain separate even though both repeat the success rule.

### COMMIT completion inside COMPOUND

The three sentences at corrected RFC 8881 §16.2.3 offsets 1080503,
1080660 and 1082079 begin or end mid-line. Extract the exact spans
as AUTO. Check the [execution loop](../crates/glidenfs/src/nfs.rs)
and [wire assertions](../crates/verify/src/wire/conformance/commit.rs)
independently. Their application here is scoped to COMMIT.

[finish_operation](../crates/kernels/src/reply.rs) receives the patched
reply, the payload start just after status, an opcode, a zero-based
index below u32::MAX and the operation error, if any. Verus proves
that success preserves the reply and allows continuation. Failure
returns the error and completed count. COMMIT failure preserves exactly
the prefix through status. SETATTR and denied lock replies have their
own body rules. This assumes the standard Vec truncation contract.
The surrounding Rust code writes the header and acts on the decision.

Test all 19 error discriminants at that boundary with a suffix present.
Keep error production and placement as separate obligations. In isolated
copies, keep the suffix, return the zero-based index or return no stop
decision on failure. Each must fail the corresponding Verus contract.

Require the [dispatcher](../crates/glidenfs/src/nfs/tests.rs) to suppress
REMOVE on error and on cached replay. A new serial must remove the file,
then replay must leave a replacement untouched. Compare the entire reply
and file contents. Separately check first-position rejection, a later
LOOKUP failure after COMMIT and GETFH, and the uncached retry.
The independent wire reader also requires the failed directory COMMIT
to suppress CREATE. An observer and the backing store check the absence
of that child. The identical CREATE tail without COMMIT must succeed.

### COMMIT verifier scope

Bind each COMMIT session to its CREATE_SESSION grant, then match the
client ID and sequence number to EXCHANGE_ID. Compare the writer and
observer on the same endpoint. Require the same scope, major ID and
minor ID during that run. Compare the writer’s WRITE verifier on
`data` with both clients’ COMMIT results, including the observer’s
COMMIT on `item`. Change each identity field and the observer’s
EXCHANGE_ID sequence independently. Each change must fail readback.

Check each successful WRITE and COMMIT in both complete reply streams
using pynfs. Count successes even in compounds that fail later. Each
writer has 54 WRITEs and 35 COMMITs, each observer has 12 COMMITs.
Require one distinct verifier within each pair. Include the six FILE_SYNC
writes outside the main window and their duplicates. Independently bind
them to OPEN, filehandle, stateid, session, count and stability.

[Volume](../crates/glidenfs/src/volume.rs) stores one array of eight
bytes on construction. Both operations borrow that volume and call
[append_verifier](../crates/kernels/src/commit.rs). Its proof covers
copying the supplied bytes. The field has no interior mutability.
Exercise two clients, two files, three requested stability levels and
both dirty and clean COMMITs. In a separate test, compare nine fresh
volume constructions over one unchanged directory. Repeated draws
can falsify uniqueness. Distinct draws cannot establish it for all time.

### Write verifier after restart

For a [provisioned export](restart.md#server-contract), reserve an epoch
before publishing the volume. The [kernel](../crates/kernels/src/commit.rs)
proves checked increment, exhaustion and injectivity of XOR with a fixed
per-export mask. The [Stateright test](../crates/glidenfs/src/volume/writeback/tests/stateright.rs)
calls those functions across 156 prefixes of up to three interrupted
reservations between two startups, at zero and near exhaustion. After
rename and before directory sync it explores both possible names.
Publishing too early must admit reuse in the negative control.

Those proofs assume exclusive ownership, a fixed mask, no rollback
and durable state after directory sync. Check file handling separately.
For [three process starts](restart.md#three-instance-recording), verify
the exact relation among returned verifiers. On the [persistent pair](linux/persistent.md#commit-after-reclaim),
check the same relation on GlideNFS, unchanged committed state across
reboot before serving, epoch one before and after the cut and epoch two
after reattachment. For Linux check only the protocol-visible change.
Keep losses without restart and ephemeral mode separate.

On the replacement connection, distinguish the cached COMMIT from fresh
requests. The [decoder](duvet/commit_wire.py) checks 32 successive WRITEs
and the following whole-file COMMIT. Match the target, order, stateid,
offset, data, count and returned stability for each WRITE. Require the
verifier from before the disconnect throughout and compare the later
COMMIT before CLOSE. Change the last byte of the first fresh WRITE
verifier and separately the fresh COMMIT verifier. Require each control
to fail at its own comparison. These observations sample one lifetime.

Use the scope and major ID to identify a logical server across restarts.
[§2.10.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.4)
allows the minor ID to change. The [restart reader](duvet/commit_restart.py)
checks three observed verifiers for one logical server. It cannot prove
that future draws will never repeat.

For [delayed writeback](#delayed-writeback-evidence), two exports
within the same GlideNFS process have separate logical server identities.
Require distinct WRITE verifiers in this fixture as an isolation check.
Replace the neighbor’s identity with the primary’s, then separately
replace both its WRITE and COMMIT verifiers with the primary’s WRITE
verifier. Both controls must fail even when the neighboring WRITE and
COMMIT agree. An error reply on the primary carries no verifier, so the
test leaves rotation after non-restart loss open.

The [dispatcher regression](../crates/glidenfs/src/nfs/tests.rs) obtains
a verifier from an UNSTABLE WRITE, caches a successful COMMIT followed
by GETFH, then fails a real sync on another inode using a descriptor
that cannot be synced. Retry the original request after the fence is
visible. Compare every result after SEQUENCE, including the original
verifier and handle. Change only the serial and require IO at COMMIT
with no verifier or GETFH. The build report requires this test by name.
This exercises the dispatcher locally. The ext4 guest checks IO retries
and recovery in separate sessions.

### COMMIT within a compound

To separate COMMIT status from compound status, use the handle of a
regular file. Send COMMIT (37, 601), GETFH, LOOKUP of `child`, then
GETFH. Expect the first GETFH to return the original handle. LOOKUP
must fail with NOTDIR ([§18.13.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.13.4)).
Require five results including SEQUENCE and PUTFH. The compound must
report NOTDIR and omit the last GETFH. Repeat with the same slot and
sequence and a fresh XID. The independent reader changes the compound
status alone, changes the final operation status alone and removes the
duplicate. All three changes must fail readback.

Separately send COMMIT without SEQUENCE, alone and then before GETFH.
Each must return OP_NOT_IN_SESSION. Substitute NOFILEHANDLE in both
status fields for each request independently to check precedence.

A client can use the current stateid after OPEN
([§16.2.3.1.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3.1.2)).
To test preservation, first close the original data OPEN. Use a fresh
owner in a single SEQUENCE, PUTFH, OPEN, GETFH, COMMIT, CLOSE compound.
Match GETFH to the known file and COMMIT to the write verifier. Pass the
special current stateid to CLOSE. A subsequent PUTFH in the middle would
change the state under test. Check the returned CLOSE stateid and use
TEST_STATEID to confirm retirement of the exact OPEN. Replace the
special CLOSE argument with the explicit OPEN stateid in the capture.
This can give the same reply while bypassing the property. The reader
must reject it.

To test termination under [§16.2.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3),
create a private directory named for the writer session. On that handle,
send COMMIT followed by CREATE of a child directory and GETFH. Both the
original and its duplicate must return ISDIR at COMMIT with no later
result. Use a second session to check absence and compare the parent's
change, size, fileid, maximum file size, mode and modification time before
the first request, between requests and after the duplicate.

As a positive control, issue the identical CREATE and GETFH suffix on
the same parent without COMMIT. The second client must find the created
child with the returned handle. At each stage match the parent inode and
absence or child inode to the backing filesystem. The host fixture uses
direct metadata reads. The guests also retain the observations in their
stdout. The session-specific name distinguishes runs on fresh filesystems
that reuse inode numbers. Check both streams' latest RPC XIDs against the
driver log. The driver establishes the order across connections. These
observations cannot exclude a transient change reversed between checks.

### COMMIT input boundaries

[Files::commit](../crates/glidenfs/src/volume/writeback.rs) takes the
suffix returned by [after_args](../crates/kernels/src/commit.rs).
Verus checks for all byte slices that a suffix exists exactly when
eight offset bytes and four count bytes are present, and equals the
input starting at byte 12. The proof relies on the standard slice
contract. Whole-file flushes ignore the field values. Target selection,
disk effects and the timing of replies require separate evidence.

To check the proof and caller together, in a disposable source copy
change only `split_at_checked(12)` in `after_args` to
`split_at_checked(11)`. Use a separate empty Cargo target directory
for each checkout, including the unmodified control. Run the pinned
Verus command for glidenfs-kernels and
`cargo test --locked -p glidenfs --lib commit_consumes_exactly_twelve_bytes_before_flush`.
Require postcondition failure and a successful 11-byte call where the
test expected BADXDR. A compiler failure does not count.

Use the [build recorder](duvet/README.md#recording-a-build). The
[argument reader](duvet/commit_args.py) checks every original byte
before completing a private copy of the arguments for the pynfs decoder.
Keep RPC rejection distinct from an NFS result. Check each duplicate,
then a complete COMMIT (37, 601) followed by GETFH. The
[caller test](../crates/glidenfs/src/volume/writeback/tests.rs) separately
checks that an incomplete argument leaves a pending write intact.

The [RPC reader](../crates/glidenfs/src/rpc.rs) calls
[reserve_fragment](../crates/kernels/src/session_replay.rs) once per
[record fragment](https://www.rfc-editor.org/rfc/rfc5531.html#section-11).
Verus checks the prefix, the new length and rejection without a change
using the low 31 bits of the marker. This relies on the vector contract.
Read completion, the fragment limit and dispatch are outside that proof.

Run `cargo test --locked -p glidenfs --lib exact_request_grant_excludes_every_rpc_fragment_marker`.
The twelve cases combine two AUTH_SYS header lengths (64 and 72 bytes)
with one or seven fragments. An 8192-byte request must execute WRITE,
COMMIT and READ. Compare the verifier, trailing bytes and backing file.
At 8196 bytes or 17 operations require a single SEQUENCE error and an
empty backing file. Test both excesses together. This exercises the
production reader with in-memory streams. It uses AUTH_NONE verifiers.

The [limit reader](duvet/commit_limits.py) checks the grants returned
by CREATE_SESSION. Count SEQUENCE, include the RPC envelope and exclude
the TCP record marker. Change only one limit at a time. Check the
previous cached reply and reuse the sequence number after rejection
at SEQUENCE. If a peer rejects later, require the error reply on replay
and use the next sequence number. Check the final file independently
for bytes left by a WRITE before a later error. Put the oversized
request's WRITE at offset 8192 and the correction at zero. READ both
8 KiB windows and check the entire backing file. Reject a one-byte
effect in the second window even if the corrected WRITE succeeded.

Run `cargo test --locked -p glidenfs --lib oversized_commit_preserves_remove_and_write_prefix`.
Move the limit through the four words of COMMIT and into WRITE, with
both cache policies. Require no removal or data change. Replay the
prior REMOVE after recreating its target. At the exact limit require
both effects, then replay and check the recreated name again.

RFC 8881 §2.10.6.4 allows rejection at SEQUENCE and recommends reporting
the crossing operation for an oversized request. GlideNFS rejects at
SEQUENCE because the record length is already known. This exception
costs the client a precise error location. It avoids applying REMOVE
or WRITE on a request already known to exceed the grant, and leaves
the slot available for correction. The [admission proof](../crates/kernels/src/session_replay.rs)
checks the supplied values, including the operation-count-first policy
when both limits are exceeded. These paired calls do not exercise
simultaneous excess, reconnect or storage durability.

### A SEQUENCE error larger than the grant

Run the [dispatcher test](../crates/glidenfs/src/nfs/tests.rs) with

```sh
cargo test --locked -p glidenfs --lib nfs::tests::tagged_sequence_error_preserves_reply_and_slot -- --exact
```

Require one passing test. With cachethis false, offer a 256-byte reply
limit. For SEQUENCE followed by COMMIT the error envelope is 44 bytes
including RPC. A 212-byte tag fills the grant. A 213-byte tag pads to
216 bytes and the error occupies 260. [§2.10.6.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.4)
permits REP_TOO_BIG at SEQUENCE even in the latter case. Check the echoed
tag, result count, opcode, both statuses and end of reply. Replay the
previous REMOVE and verify its replacement file survived. Retry the
rejected serial with an empty tag and expect NOFILEHANDLE at COMMIT.
Repeat that uncached request and expect RETRY_UNCACHED_REP.
Under [§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3)
check the actual lease timestamp after each call. Seed it one second in
the past before each comparison. Neither SEQUENCE rejection may renew
it. The cached replay, corrected request and uncached retry must each
renew it, including when COMMIT returns an error.
This drives the Rust dispatcher with a simulated RPC envelope. The TCP
comparison below checks transport behavior separately.

#### Tagged COMMIT over TCP

This comparison is [paused](results.md#partial-recording-at-983dfe1).
The live fixture is disabled. Keep the prior captures offline and the
discrepancy open. The dispatcher test checks the local SEQUENCE decision.
It cannot establish interoperability. Require a suitable reference
environment and a fresh matching pair before claiming a TCP result.

### COMMIT reply limits

Run `cargo test --locked -p glidenfs --lib commit_reply_counts_rpc_verifier_and_trailer_on_execution_and_replay`
and `cargo test --locked -p glidenfs-kernels --test commit rpc_reply_capacity_excludes_only_the_record_marker`.
Vary the synthetic RPC verifier and trailer independently. Require a fit
at 212 cached bytes and 256 uncached bytes. One word over must leave the
write pending. A wider replay must preserve the cached success. After a
cached error a narrower envelope must return the same error and READ
bytes. These calls test envelope accounting without generating tokens.
The paired AUTH_SYS calls check the actual RPC lengths on both peers.
The COMMIT decision covers the negotiated forechannel. Backchannel and
RDMA obligations stay separate.

Verus checks `capacity` against the full prefix, excluding the four-byte
record marker and reserving the trailer. In a disposable copy change
`let prefix = framed - 4` to `let prefix = framed`. Require a failed
postcondition and a failed exact-fit dispatcher test.

Prove the [production sizing functions](../crates/kernels/src/reply.rs)
with Verus. For all grants, the bound is the response limit or, when
caching, the smaller limit. Compare admission against mathematical
addition for every machine-sized payload and remaining capacity. Charge
the next size error only when another operation follows. In a disposable
copy change SETATTR's return value from 12 to 8 while keeping the
postcondition. Require verification to fail on that postcondition.
The proof assumes correct inputs from the session and dispatcher. It
checks the chosen error policy. RFC 8881 §§2.10.6.4 and 18.36.3
describe both limits without an explicit tie breaker. For a requested
cached reply that would cross both, use REP_TOO_BIG_TO_CACHE because
the cache rule explicitly requires it. Check Linux independently.

Use [Hegel](../crates/glidenfs/tests/properties/commit.rs) for interacting
session grants, READ padding and following operations. Each draw exercises
both cache modes, the largest fitting padded READ size and the next XDR
word. Run a larger sample with

```sh
HEGEL_TEST_CASES=2000 cargo test --locked -p glidenfs --features krb5i,fixture --test properties commit::reply_budget -- --exact --test-threads=1
```

Require `1 passed` in the summary. Use the granted limits. Count 24
bytes for the RPC reply, 12 for COMPOUND,
44 for SEQUENCE, 8 for PUTFH, 16 for the READ header and 16 for a successful
COMMIT. Reserve 0, 8 or 12 bytes for no following operation, a GETFH error
or a SETATTR error with its empty bitmap. Compare the full READ bytes and
the remaining results. On overflow check the precise operation and final
status. Exercise both distinct limits and cases where one extra word
would exceed both grants.

Change byte zero in the fixture before replay. Repeating READ would now
return different bytes. Require the original cached reply apart from XID.
For uncached requests also allow RETRY_UNCACHED_REP on PUTFH. Advance the
slot and check the final file to detect an unintended truncation.

These expectations exercise GlideNFS's full READ and operation-level
error path. [RFC 8881 §2.10.6.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.4)
allows other choices, including rejection at SEQUENCE. The property
samples inputs and shrinks failures. Reply bytes alone cannot establish
whether a rejected COMMIT issued a sync.

Pair that property with the [writeback test](../crates/glidenfs/src/volume/writeback/tests.rs).
For each of the two errors and all three suffixes, start with a pending
UNSTABLE write. Try both one word and one byte short. Require the
pending witness with unchanged batch counter, an empty payload and the expected
error. Supply the exact space and require the verifier and no pending
write. The direct test passes only the following opcode to the production
operation. Hegel sends the full compound. The unit test cannot establish
descriptor identity or count filesystem calls.

#### Linux and GlideNFS at the same reply boundaries

Run the [paired case](../crates/verify/src/wire/commit_budget.rs) with the
[local guest prerequisites](duvet/README.md#recording-a-build). For a
focused diagnostic with a trusted release server use

```sh
cargo build --locked -p glidenfs --features krb5i,fixture --release
CANDIDATE="$(realpath "${CARGO_TARGET_DIR:-target}/release/glidenfs")" cargo test --locked -p glidenfs-verify --features krb5i --bin glidenfs-verify fixture::paired::live_ext4_commit_budget -- --exact --ignored --nocapture --test-threads=1
```

The full recorder also runs the [independent decoder](duvet/commit_budget.py)
over the captures with the recorded pynfs bindings. Request cache and
response limits of 512/4096, 512/512 and 512/515 bytes. Use the grants.
Test both cache modes on the first session and cached replies on the
other two. Cross three suffixes with the largest fitting READ and one
more XDR word. Record the operation that actually failed. An earlier
error can change whether COMMIT executes. RFC 8881 §2.10.6.4 permits
early rejection. Keep all differences visible.

Each guest seeds a 1 MiB file and traces ext4 sync entry and exit for
its device and inode. Require one successful warmup sync. Before each
probe replace the first page with a distinct pattern using UNSTABLE4.
Read the entire file in the guest and sample cumulative sync counts
before and after the probe, after each cached duplicate on the same
connection and after a fresh successful COMMIT. Check all 91 snapshots,
including the zero tail. A failed COMMIT has no sync. A success followed
by an error has one. Each cached replay adds zero and each fresh control
adds one. Reconcile the final raw events with the guest process, inode,
success, order and cumulative times. The guest observations can detect a
truncation still visible at the checkpoint. They cannot establish crash
durability, transient state or replay after reconnect.

### COMMIT batch histories

Run `cargo test --locked -p glidenfs-kernels --test commit` and
`mise run verify:evidence`. The [production decisions](../crates/kernels/src/commit.rs)
operate at two points in the [caller](../crates/glidenfs/src/volume/writeback.rs).

1. Under the pending lock, take a snapshot. Verus proves that a pending
   write takes priority and records the exact detach counter. With no
   pending write, sharing requires an active flush with a matching inode
   generation. The caller reads the generation only in this last case.
2. Under both the sync and pending locks, after permission and export
   checks, choose the batch. Verus proves when to reuse a completed sync,
   when to sync directly and when to take the retained file descriptor
   and advance the counter modulo 2⁶⁴.

The [disjoint extension test](../crates/glidenfs/src/volume/writeback/tests.rs)
observes an active flush and then writes at offsets 0, 4097 and 8193.
Finish the older flush and its follower. The new writes must remain
pending. From another client, try (0, 0), (0, 3), (4097, 0) and
(4097, 4099) on fresh fixtures. Each must detach one more batch, clear
pending state and preserve the exact bytes, holes and length. This checks
a specific schedule and visible data. Recovery needs separate crash cuts.

The caller must observe the correct generation, count only detached
batches and serialize each completion
or fence the export on failure. A full counter cycle can force another
sync. An unchanged counter alone can never justify skipping a sync for
a waiting writer. This reasoning applies only to the detach counter.
The separate inode generation must advance on every relevant mutation
and must never repeat during an active flush. Otherwise a follower
could mistake a later change for a generation already being flushed.
That generation also uses wrapping arithmetic. The proof assumes those
snapshot properties and does not cover the locks or storage.

For a focused check run
`verus --crate-type=lib --verify-module commit crates/kernels/src/lib.rs`.
In separate temporary copies of the module, change only the executable
branch to return `Waiting(0)` or invert the generation equality guard.
Require a failed postcondition in each copy. The full profile still
requires verification of the entire crate.

Run `cargo test --locked -p glidenfs --lib volume::writeback -- --nocapture`
under an unprivileged account. The [Stateright model](../crates/glidenfs/src/volume/writeback/tests/stateright.rs)
replays each terminal history through the production snapshot, batch
selection and completion code. Start with one pending write. Order leader
begin and finish, follower observation, another write and a hard link.
Count a successful sync only through the revision at its start. Track
writes independently of the implementation's batch and generation counters.
Check whether sharing was possible separately from whether the observed
changes were covered.

Derive the exact counter from expected detachments in each history.
Two separate caller tests cover an intervening FILE_SYNC4 drain with
and without another UNSTABLE4 write, and a detach across the counter
boundary. Seed the latter at the maximum and require the queued COMMIT
to preserve the next write across the wrap. This exercises one wrap.

With begin before finish there are 60 orders. Another 15 add an overtaking
COMMIT and write. Repeat those 75 with a permission denial. Force a failed
leader sync last in the other 24 histories. The checker must finish and
reach all 174 terminals. A clean sync must also propagate a real file
descriptor error. These schedules expose transitions at lock boundaries.
Use threaded tests for blocking, independent storage faults for delayed
errors and recovered images for persistence. The model does not prove
all interleavings or the underlying storage contract.

### Two inodes and a delayed sync error

Run `cargo test --locked -p glidenfs --lib delayed_sync_failure_fences_overlapping_writes_and_commits`.
The [Stateright model](../crates/glidenfs/src/volume/writeback/tests/stateright.rs)
starts one production flush on each file and queues another COMMIT
on the second. Order two new UNSTABLE writes, both sync completions
and the queued COMMIT. The second sync must complete before the queued
COMMIT can proceed. This leaves 60 schedules. A descriptor opened with
`O_PATH` forces the first sync to fail at its scheduled completion.

Predict acceptance from the position of that failure. Compare fresh
COMMIT results, pending witnesses and both files' live bytes, then check
the export returns all descriptor permits on drain. The failure is
a descriptor error. Device loss, replay and physical recovery require
separate observations.

### Saved handle after last-link removal

Use the [paired Linux setup](duvet/README.md#recording-a-build) with the
release server as CANDIDATE. Run the following from the repository root.

```sh
cargo test --locked -p glidenfs-verify --features krb5i --bin glidenfs-verify fixture::paired::live_ext4_commit_stale -- --exact --ignored --nocapture --test-threads=1
```

[Create](../crates/verify/src/wire/commit_stale.rs) a new file with
GUARDED4, close it, and check its type, single link, fh_expire_type,
verifier and filehandle. In one COMPOUND, save the filehandle, remove the
only name via the directory, restore the saved handle, COMMIT and GETFH.
The [reader](duvet/commit_stale.py) checks the entire result prefix.
Record the failing operation even if COMMIT never ran. On success, compare
the verifier and handle with the baseline. Present the handle again in a
new RPC, then separately check the name is gone. The saved reference can
remain usable after the last name disappears.

### Slot progress across COMMIT retries

Run `cargo test --locked -p glidenfs --lib commit_slot_retries_across_wrap`
and `cargo test --locked -p glidenfs --lib pending_commit_rejects_duplicate`.
Start one slot at 0xfffffffe. Alternate the cache flag across the next
two serials in both orders. A second session changes the data between
dispatches. Check the READ result, the later LOOKUP error and the new
pending write after retry. A fresh COMMIT on serial 1 must flush that
write. Separately hold a running reservation and check the duplicate
and the next serial before and after completing it.

The [slot proof and model](replay.md) cover decisions and the stored
request and reply bytes. The dispatcher uses fresh bindings in memory.
For transport evidence combine the [uncached reconnect](#uncached-commit-after-reconnect),
[successful replay](#commit-after-disconnect) and [sync counts](#linux-and-glidenfs-at-the-same-reply-boundaries).
At each negotiated reply limit, match the earlier prefix and status
and verify that the next control COMMIT syncs once. The paired cached
error duplicates use one connection. The separate reference comparison
remains blocked and cannot establish slot preservation on a SEQUENCE error.

### Uncached COMMIT after reconnect

Use the [paired Linux setup](duvet/README.md#recording-a-build).

```sh
cargo build --locked -p glidenfs --features krb5i,fixture --release
CANDIDATE="$(realpath "${CARGO_TARGET_DIR:-target}/release/glidenfs")" cargo test --locked -p glidenfs-verify --features krb5i --bin glidenfs-verify fixture::paired::live_ext4_commit_uncached -- --exact --ignored --nocapture --test-threads=1
```

[Send](../crates/verify/src/wire/commit_uncached.rs) SEQUENCE at serial 5 with
cachethis false, then COMMIT(37, 601) and GETFH. No current handle is set in
this compound. Capture the first reply with TCP peek, leave it unconsumed
and disconnect. Resend the original body with a fresh XID on a new
connection to the same server. Only then interpret the original reply.

The [independent reader](duvet/commit_uncached.py) requires NOFILEHANDLE
on the original COMMIT. On retry check SEQUENCE success, the entire
second result and absence of GETFH. [§2.10.6.1.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.3)
permits caching and certain alternative errors even with cachethis false.
GlideNFS's [uncached branch](../crates/glidenfs/src/nfs.rs) emits
RETRY_UNCACHED_REP at operation two. The comparison also recognizes a
repeat NOFILEHANDLE from Linux. That status alone cannot establish
caching. Require CLOSE at serial 6 and unchanged backing data. The ports
are fixture observations. The capture records RPCs and cannot independently
establish TCP delivery, disconnect timing or absence of internal re-execution.

### COMMIT after disconnect

Use the [recording profile](duvet/README.md#recording-a-build) on both
peers. Keep same-connection duplicate probes separate. [§2.9.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.9.2)
and [§2.10.6.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.2)
limit client retries to connection loss. The [driver](../crates/verify/src/wire/rename.rs)
records the unanswered request before waiting for a second client.

1. Require an unstable write on the open data file. Send a cacheable
   compound with COMMIT at offset 37 for 601 bytes, GETFH, then a
   same-directory RENAME of a separate marker. Ordered execution under
   [§2.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.3)
   makes the rename visible only after success of the preceding operations.
2. On another client and session observe a changed directory, the original
   marker handle at its new name and absence at the old name. Close the
   original connection without reading the response. Reconnect from a
   different port. The fixture records these events. It cannot establish
   whether reply bytes reached the TCP stack.
3. Keep the original request bytes except for the XID. Require the same
   session, slot, sequence, arguments and principal. For a SEQUENCE-only
   DELAY, [§15.1.1.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.1.3)
   permits another full attempt at the same slot and sequence. An in-progress
   misordered response leaves this test inconclusive. The prose in §2.10.6.2
   uses NFS4ERR_MISORDERED. The XDR name is NFS4ERR_SEQ_MISORDERED (10063).
4. Validate the returned verifier and data filehandle. Match both change
   records to the observed directory transition. Check the same names,
   handle and directory change afterward. Undo the marker and read back
   the written block. The [reader](duvet/commit_wire.py) checks the
   manifests and paired wire records independently of the Rust decoder.

This tests one visible directory mutation. It cannot establish the number
of sync calls, internal cache use, durability or retry during a blocked sync.
Those require separate observations.

The [mounted Linux loss cases](restart.md#linux-resend-recording) withhold
the request **before** the original server can process it. After restart
the old session fails at SEQUENCE (§2.10.13.1.4). Check the session,
slot, sequence, cache flag, principal, filehandle and COMMIT range.
Report the RPC XID and highest slot separately. In a diagnostic disconnect
Linux kept its XID and slot 0 but raised `sa_highest_slotid` from 0 to 1.
This field reports slot usage within the grant (§§2.10.6.1 and 18.46.3).
The retry identity in §2.10.13.1.2 uses the actual slot. A false retry
under §2.10.6.1.3.1 requires an existing cached tuple. Neither loss case
creates one. These observations leave argument changes on cached retries
an independent question.

Check how the connection was associated on each boot. In this
fixture the client uses SP4_NONE and the server grants
`CREATE_SESSION4_FLAG_CONN_BACK_CHAN` on the creating connection.
[§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
associates both channels. Require the granted flags, AUTH_SYS callback
parameters and a matching CB_NULL exchange on each boot. Count any
additional BIND_CONN_TO_SESSION calls. For each require a standalone
operation with the same session, both directions, TCP and success.
[§18.34.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.34.3)
allows redundant associations. The number of extra calls can vary.

### Empty COMMIT after recovery

Run `cargo test --locked -p glidenfs --lib commit_after_independent_sync_and_reattach`.
The test uses a separate file descriptor to synchronize an acknowledged
UNSTABLE write. The first COMMIT still sees a pending witness. The next
COMMIT has none. A newly attached volume also starts with no witness.
The companion `clean_commit_checks_the_sync_result` requires IO on an
actual sync error, even in the empty case.

The [paired reboot](linux/persistent.md#commit-after-reclaim) covers the
case that reattachment alone misses. Require both peers to have lost
all 4096 uncommitted bytes. Confirm success with a changed verifier,
unchanged handle, baseline READ and recovered disk before resend.
Any surviving new bytes leave the full-loss verdict open. Require both
the simulated three-start and persistent cases on the same build.
Verus checks selection for supplied snapshots. The two-restart Stateright
model checks client eligibility, including 2048 terminal histories.
Neither establishes a universal storage guarantee or verifier uniqueness.

### One COMMIT after sixteen writers

Racing sixteen COMMIT calls lets several syncs finish before the storage
cut. For the [whole-file case](linux/persistent.md#commit-range-recovery),
use one observer instead. Each of sixteen independent clients writes
a distinct stripe on the same file and receives a full UNSTABLE4 reply.
Keep every connection open. Only the observer sends COMMIT(0, 0) and GETFH.

Require all eighteen trials, [decoded again](duvet/commit_range.py)
on each audit, plus the named caller tests, [batch histories](#commit-batch-histories)
and Verus contracts for argument consumption, observation and selection.
This pair contributes to the whole-file and outstanding WRITE rules. The writer loop establishes
the order between streams. The separate captures establish the order
within each stream. The sync trace and recovered image cannot say when
each byte first became durable. Concurrent extensions are exercised by
the local disjoint-write test and bounded histories. The crash trial
covers writes acknowledged before COMMIT. Other metadata changes,
two dirty inodes, empty flushes after loss and general storage failure
remain separate obligations.

### One selected file with two dirty files

For [§18.3.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3),
isolate the current filehandle from the identity of the writer. Two
clients dirty different files. A third commits one file. Check full
UNSTABLE4 replies, distinct open handles, matching verifiers, the final
GETFH and the [recovered image](linux/persistent.md#commit-range-recovery).
Also require the sixteen-writer case on one file. Together these check
that the scope includes other writers on this file.

Trace both inodes. Require one successful sync on the target and no
explicit sync on the other inode in this fixture. That event count is
a check on these implementations. The RFC allows unrelated bytes to
become durable. Accept old and new values independently for those bytes.
A trace restricted to the target alone could hide extra work.

The [caller test](../crates/glidenfs/src/volume/writeback/tests.rs)
selects each file in turn and checks failures on each descriptor.
[Verus](../crates/kernels/src/commit.rs) starts from a supplied snapshot.
Stateright explores histories on one inode. File selection, OS sync
and recovery each require separate observations.

### Metadata across LINK and an extending WRITE

Take three GETATTR snapshots on the open file, before LINK, after LINK
and after the UNSTABLE4 extension. Require the same file ID, distinct
change values and link counts 1, 2, 2. Check the directory and file
handles around LINK. LINK may have persisted its own effects. Preserve
its trace separately before starting the WRITE. Check a single successful
full sync on the data inode during the WRITE and COMMIT window.

The [wire reader](duvet/commit_linked.py) supplies the final size and
timestamps. After the cut, use the [recovered image](duvet/ext4_time.py)
to check both names independently. Require the exact inode, two links,
mode, owner, group, size, ctime and mtime including nanoseconds. Reject
two distinct inodes even if their bytes match. The LINK and WRITE may
share a ctime tick. A separate [caller test](../crates/glidenfs/src/volume/writeback/tests.rs)
and Stateright histories exercise a LINK during an older sync. The
Verus contracts for observation and selection assume accurate generation
samples. A changed generation prevents sharing an older in-flight flush.

### COMMIT during a sync

Use the [eighteen storage trials](linux/persistent.md#commit-range-recovery).
For the blocked whole-file pair, hold only the disposable storage VM after
UNSTABLE WRITE. Keep the NFS VM running.

1. Send a cacheable SEQUENCE, PUTFH, COMMIT(0, 0), GETFH. Save the
   original call without consuming a reply. Require a trace of one
   data-inode sync entry with no exit. A nonblocking peek must return
   WouldBlock before disconnect. Reject queued bytes and EOF. This is
   one client-side sample while the storage VM is stopped.
2. Reconnect from a distinct local port. Preserve all bytes except XID.
   Require DELAY as the only result, at SEQUENCE. Another snapshot must
   still show the same task, timestamp, device and inode with no exit.
   A permitted misordered reply would leave this scenario unverified.
3. Resume storage. Repeat the original request with fresh XIDs until
   success or the deadline. A DELAY at COMMIT would require a new slot
   or sequence under [§15.1.1.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.1.3).
   That case needs separate evidence.
4. Check the WRITE verifier and handle, then request the storage cut.
   Match both snapshots to the entry in the final trace and require
   one successful exit. Independently decode the exchanges and read
   the recovered ext4 image. Reject missing snapshots, changed requests,
   missing DELAY, a different response, and identical local ports.

Time the retry from observation of RESUMED through validation of the
entire successful reply. The local acceptance window is strictly under
three seconds. This is a test bound. The RFC assigns no such deadline.
A blocked socket may report a failure later. Count polls after resumption,
excluding the original held DELAY and including the final success.
Compare the counts to the decoded wire and require time for the 10 ms
sleep after each additional DELAY.

On failure keep the original error and attempt one final trace snapshot
before teardown. Record snapshot time separately. A sync can finish
during collection. The trace alone cannot date slot publication or
explain a timeout. A failed retry never authorizes a recovery cut.

The driver establishes order between logs. The observations cannot
establish the original reply bytes, an internal cache hit, the number
of logical executions, or whether the delay affected lease renewal.

## Checking a wire claim independently

For [COMMIT](protocol.md#commit-obligations), check the source positions
of the unkeyed paragraphs and XDR declarations before linking code.
Use a decoder that shares no encoding routines with either Rust peer.
For each capture, connect the actual session to the client and negotiated
role, then follow the filehandle from its grant through the operation
and its retry. Check every result arm and consume the entire XDR body.
A final success status cannot reveal a missing operation.

Keep the original streams, the generated decoder, the exact build and
the [checks that tie them together](duvet/README.md#recording-a-build).
Break one field or remove a replay and require the expected failure.
Check that substituting the first trial for the second also fails.
Report discrepancies even when both sides returned success. Separate
connections establish only per-stream order. For persistence, compare
recovered bytes and metadata after an independent storage cut.

### COMMIT worklist observations

Start from a corrected source offset. Split distinct obligations in the
same paragraph, and keep the offsets of every paragraph that restates a
rule. Record the client decision separately when a paragraph mixes roles.
Use the independent reader to identify the operation that actually
failed. For instance, a DELAY at SEQUENCE during a stalled whole-file
sync supplies no observation of DELAY at COMMIT. Keep the two servers
separate. The [error inventory](duvet/commit_errors.py) reads each peer’s
decoded results after capture validation. Count distinct COMMIT statuses
per peer. Exclude errors from RPC, local tests and other operations.

Count same-connection pairs only after matching the original and retry
results in each profile. Report first-position COMMIT separately because
it has no slot. Read size, mode and ownership from the recovered directory
listing. An unchanged mode can confirm the observed value but cannot show
that an update persisted. Keep the remaining check visible in either case.

The [worklist](duvet/README.md#commit-worklist) checks
[CURRENT_FH](duvet/README.md#current-filehandle-preservation) directly
from the captured GETFH replies. Iterate on failing cases, replay saved
captures when a reader changes and run the affected tests after each fix.
Use a fresh combined run for acceptance. Track missing proofs and
unresolved differences separately from source links.

### Dead sessions

A dead persistent session can replay cached results. A new request
fails at SEQUENCE when only the session ID and slot table survive.
A partially executed compound can reach an unexecuted COMMIT after
restart and fail there instead (§§2.4, 2.10.6.5, 15.1.11.5 and 18.46.4).

Check the CREATE_SESSION structures and flags against both RFC XDR
sources. For the writer and observer in each conformance and ext4
operations capture, match the SEQUENCE session ID to the unique grant.
Trace the grant through its request to EXCHANGE_ID by client ID and
sequence. Check both requested and granted flags. Keep the server role
separate from persistence. Changing the flags or role in either stream
must fail the reader.

The [production grant](../crates/kernels/src/session_replay.rs) retains
only a requested backchannel. Verus proves the mask for every input.
The [caller test](../crates/glidenfs/src/session/lifecycle.rs) requests
persistence alone and with other flags, then tries an invalid flag.
A build needs both named tests, the proof, the §18.36.3 source pair
and all eight decoded grants to exclude DEADSESSION for these sessions.
Keep persistent replay in other profiles open. Reproduce with the
[recording procedure](duvet/README.md#recording-a-build).

### Error conversion and overlapping writes

Check the OS error conversion separately from the Verus storage contract.
[Use named errno constants](../crates/glidenfs/src/volume/writeback/tests.rs)
on the input side and [RFC status values](fixtures/commit-errors.in) for
the final COMMIT status. Check host errors that collide numerically with
unrelated NFS codes. Verify that a failed sync fences the export even
when that same error at reopen would allow a retry.

A second UNSTABLE write during a detached flush needs a new file
description. Mark its file position and verify the first description
does not move. After the first flush fails, check that the second
description retains the marker through rejected calls until shutdown.
Separately issue a disjoint DATA_SYNC or FILE_SYNC write before the
first COMMIT. Force only the older retained descriptor to fail sync.
The newer bytes can be written, but neither this WRITE nor the first
COMMIT may return success. These local tests exercise the actual Rust
paths. The guest below covers delayed device failure.

### Delayed writeback evidence

Run the [two fixtures](linux/README.md#delayed-writeback) against the
same kernel. Bind each guest's serial log to its wire nonce, CLOSE choice
and distinct boot ID. The [wire reader](duvet/commit_writeback.py) checks
the original issue order, splits the two sessions and uses the same OPEN
and SEQUENCE checks as the recovery reader. The [guest reader](duvet/writeback_guest.py)
checks the error mapping, fsync witness, direct reads and the neighboring
export's process, listeners and payload. The streams establish order
within each recording. The fixture coordinates their relative timing.

On the candidate CLOSE trial, follow the original WRITE through process
loss and a remount of the same guest ext4 filesystem. Require the same
boot, device, inode, extent start and client snapshot digest, with a new
PID and later start time. Check the original and new logical server,
opaque filehandle and session using independent EXCHANGE_ID and
CREATE_SESSION results. Compare the new COMMIT verifier directly to the
original UNSTABLE reply. Check the first COMMIT and duplicate before any
resend, then compare the 8192-byte READ to both direct reads. Original
zeros distinguish the lost overwrite and refused adjacent WRITE from
recovery of either payload. This observes restart following a real error.
It leaves verifier changes within a running server open.

Compare the decoded outcomes to the manifest, named test, process exit
and diagnostics. Preserve Linux's failure only when all four original
COMMITs and retries succeed with the original verifier despite observed
loss. Reject a mixed result for review. Never count a failed test as a
pass. A successful guest test covers these ext4 cases only. It leaves
GlideFS writeback failures and whole-host loss open.

### Writeback during COMMIT

Keep two timings separate. Above, a different file description has
already observed the error before NFS COMMIT. Here the error reaches
a pending COMMIT. Use the [paired guest test](linux/README.md#delayed-writeback)
and [independent decoder](duvet/commit_overlap.py).

1. Open two clients on the same export. The first makes and reads back
   an unstable 4096-byte overwrite. Suspend the guest device mapping.
   Issue whole-file COMMIT followed by GETFH. Observe one ext4 sync
   entry for that inode and no exit. Check that no reply is queued.
2. The second client overwrites the adjacent block or a second inode.
   Require UNSTABLE4 with the same verifier. Check the same pending
   sync and empty reply queue again. Only then release the mapping.
   The single capture places both frames of the second WRITE inside
   the first COMMIT exchange. The guest trace independently supplies
   the pending sync and the eventual EIO. The controller coordinates
   the two observations. They have no common clock.
3. Require IO at COMMIT with no GETFH, then the exact retry result.
   Check the independent descriptor's EIO and restore the mapping.
   Read the failed block and its neighbor through both the file and
   the device using direct I/O. Read the second file directly as well.
   Verify both payloads again after each client's fresh COMMIT and retry.
4. Compare actual verifier bytes across successful replies. The Linux
   profile requires the same new verifier on both clients. The GlideNFS
   profile requires IO on both. Those are observed choices. Section
   18.3.2 permits no verifier in an error reply. A server that refuses
   further writes has yet to demonstrate the verifier change required
   by §18.3.3 when service continues after possible loss.

Direct reads and the witness can force writeback. They establish the
observed contents after the error, without proving the second write
was durable at acknowledgment. The [60 schedules](#two-inodes-and-a-delayed-sync-error)
check publication of a failure at production lock boundaries. Neither
test covers a failure invisible to all of the server's descriptors.

### Loss in the storage cache

The [cache trial](linux/persistent.md#cache-disk-write-loss-under-commit)
takes the same observation to the layer below the guest. The ext4 sync
fails because the cache VM's disk write is held and then lost, not because
the NFS guest's own mapping fails. Compare the peers at three points:
COMMIT, its retry and a fresh COMMIT on a new serial. GlideNFS reported IO
at all three. Linux reported IO at the first two and success with a changed
verifier at the third. Section 18.3.3 requires that verifier change once
service continues after possible loss. The trial does not decide whether
GlideNFS may return IO indefinitely. The descriptor discrepancy above and
the verifier obligations for events other than restart stay open.

Recovery has two checks. Both seeds must survive byte for byte and the
pending overwrite must be absent. The recovered ext4 state must be recorded
as it is. Here it was "clean with errors", which a clean fsck would hide.
Do not count the diagnostics 595cb5b8bee73ec6 or b1ab9541b8197c16, which
exposed a second cache sync and the journal warning. Never transfer this
evidence to another server build.

## Worked example — OPEN share reservations

[§9.7](https://www.rfc-editor.org/rfc/rfc8881.html#section-9.7) compares
the incoming access and deny bits against all existing grants on the file,
including the requester's own. [§18.16.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.3-27)
describes the same-owner upgrade. Check the incoming modes before combining
them with the owner's prior grant. [§18.16.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.4-12)
requires INVAL for zero base access.

The [extractor](share_table.py) reads XML blocks 9.7-3 and 9.7-6 and
checks the seven base masks against [RFC 5662](https://www.rfc-editor.org/rfc/rfc5662.html).
It takes the zero check, both intersections, their disjunction and the
ordered status names from the published algorithm. Extracting the terms
avoids unmatched parentheses and a missing brace. Map the pseudocode's
`NFS4ERR_OK` to XDR `NFS4_OK`. The branch structure, meaning of nonzero
and the selection of prior opens are human interpretations.

Regenerate the [table](fixtures/share-status.in) locally. Rows are held
masks and columns are requested masks. Both use `4 * access + deny`.

```sh
set -eu
src=$(mktemp -d)
for file in rfc8881.xml rfc5662.txt; do
    curl -fsSL "https://www.rfc-editor.org/rfc/$file" -o "$src/$file"
done
python3 verify/share_table.py "$src" > "$src/share-status.in"
cmp "$src/share-status.in" verify/fixtures/share-status.in
```

The [production scan](../crates/kernels/src/shares.rs) proves by induction
that checking one reservation at a time gives the same answer as comparing
against the aggregate masks. Its result includes only this owner's upgrades.
The [finite test](../crates/kernels/tests/share.rs) compares the actual
Rust to the table for every pair of prior masks, incoming mask and three
owner placements. This includes synthetic states to exercise the algebra.
The test and the [wire client](../crates/verify/src/wire/conformance/shares.rs)
share the table. A separate cross-check treats READ and WRITE as sets
and tests whether either side asks for a right the other denies.

Use the [Verus toolchain](replay.md) and [Linux fixtures](README.md#run-locally).
Keep the proof output for the exact source. A cached Cargo build alone
doesn't show which obligations were checked.

```sh
RUSTUP_TOOLCHAIN=1.99.1 CARGO_TARGET_DIR="$src/proof" \
    cargo verus verify --locked -p glidenfs-kernels
cargo test --locked -p glidenfs-kernels --test share
mise run check
CANDIDATE="$PWD/target/release/glidenfs" cargo test --locked \
    -p glidenfs-verify --bin glidenfs-verify live_ext4_shares -- --ignored --nocapture
```

[OPEN](../crates/glidenfs/src/volume.rs) still supplies the file and owner
matches, walks the map under lock and publishes the result. Verus covers
the entries supplied to the scan. The live test varies both components of
owner identity and checks stateids, competing opens, release and retry.
It cannot establish that every concurrent execution supplies all entries.
Delegation preferences, downgrade, replay, expiry and recovery need
separate evidence.

## Resolved reference deviations

A reference peer's behavior never decides a row. When the reference violates
the RFC, `commit_pilot.DEVIATIONS` can resolve it as "Reference deviates; RFC
decides" only if the GlideNFS observation passes on this build, the reference
observation is recorded in the same run, and the entry cites the violated
sections. Each condition has a control in `verify/duvet/test_deviation.py`; a
GlideNFS failure is never resolved. Fail-closed loss and random-verifier
uniqueness are likewise closed only with their stated reading and limit in the
row.

## Fault hooks

Cascading power-loss recordings arm the `fixture` seams in
`crates/glidenfs/src/volume/disk/durable/fault.rs`. Default builds compile them out.

### Deep Hegel runs

The properties in `crates/glidenfs/tests/properties` run 200 cases each by
default (40 for the callback property, which waits on a peer), so CI stays
fast. `HEGEL_TEST_CASES` raises the budget and `HEGEL_SEED` picks another seed
(decimal, or hex with `0x`); `mise run test:props:deep` uses 50,000 cases.
A deep run on a throwaway AWS spot host, every property in its own process
and several seeds at a time (summary and one log per property and seed in
`~/.cache/gnfs-evidence/<label>/pull`):

```sh
~/.cache/tmp/gnfs-hegel-aws.sh --src <worktree> --name <label> --cases 50000 --seeds 1,2,3
```

A failing property prints its shrunk case and a `reproduce_failure`
attribute. The shrunk case becomes a fixed regression test that is red on the
unfixed server before the fix. The areas: `malformed.rs` (damaged and
mis-framed records, bounded memory, the next client served), `model.rs` (two
clients against a model of files, share modes and locks), `tenants.rs`
(two tenants with equal names and identities, and ids offered across them)
and `callbacks.rs` (a client that answers the server's callbacks wrongly).
