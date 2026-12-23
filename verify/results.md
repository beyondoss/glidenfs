# GlideNFS local results · 2026-12-20 UTC

For historical profiles use a clean checkout of the revision in the
heading. Apply the [current setup instructions](duvet/README.md#recording-a-build)
before following that revision's recording procedure. Earlier instructions
omitted installation steps. Private evidence IDs identify the original
runs. A fresh invocation generates new names.

## Cache writeback trial at 7255253969526888

Focused run `7255253969526888` used release server
`9ac0b938a36773d612899cb5f03dc82d08ee3419b7f8bda0f14510e4f05e99d6` and
passed. The independent reader reproduced it, including 11 wire controls
across both peers. This is a focused trial. It is not part of a combined
recording and it adds no verified server behavior: the seven open behaviors
and the 1,227-row inventory (40 paired, 1,187 unpaired) are unchanged.

| Peer | COMMIT | Replay | Fresh COMMIT, new serial |
| --- | --- | --- | --- |
| GlideNFS | IO | IO | IO |
| Linux | IO | IO | success, changed verifier |

Both original 1 MiB seeds survived and the pending 4096-byte overwrite was
absent. ext4 recorded "clean with errors"; a clean fsck alone does not
establish clean recovery. Diagnostics 595cb5b8bee73ec6 and b1ab9541b8197c16
are not passing runs.

Revalidation of the reader on the merged tree: the Python suite of 226 tests
passed, the 14 focused cache reader tests passed and the readback of the
private evidence succeeded with JSON on standard output and an empty
standard error. A wrong server or kernel identity, a changed capture, a
manifest naming another build and missing files were each rejected.
The recorder integration (`GLIDENFS_FIXTURE_ROOT`, `audit.py --record`) has
not had an end-to-end run.

## Partial COMMIT recording at 773abf7

Run `evidence-fogzvcgs` repeated the combined profile with the
[corrected resend reader](#incomplete-commit-recording-at-1a6db70).
It ended as expected with "partial recording saved": the paired tagged
SEQUENCE comparison stays paused after the
[reference guest fault](#partial-recording-at-983dfe1). Offline readback
reproduced an identical worklist. Of 361 selected tests, 337 passed, 21
were ignored, 2 were blocked by the paused comparison and 1 failed. The
failure is the known Linux discrepancy: `linux_delayed_writeback`
returned success with the original verifier on four COMMITs and their
retries after observed writeback loss, in both CLOSE variants. GlideNFS
returned IO on the same calls. Verus verified 47 functions with zero errors.

Both real Linux client resend cases passed the reader that rejected the
earlier run. Both peers withheld the original calls. Each boot had one
extra bind, and the replacement returned BADSESSION.

| Count | Result |
| --- | --- |
| Server behaviors observed | 38/39 |
| Server behaviors verified | 32/39 (30 at 72b6c4b) |
| Direct COMMIT errors, each peer | 11/19; 3 seen only at other operations; 5 unobserved |
| Duvet rows | 1,227; 43 exact link pairs; 1,184 unpaired |

Seven behaviors remain open: recovery after cascading power, OS and
hardware failures; a unique verifier for each server instance; a verifier
change on every non-restart event that may lose uncommitted data; reporting
an unexpected delayed writeback error (Linux FAILED, GlideNFS passed);
preserving the slot sequence ID on a SEQUENCE error; preserving the previous
reply cache entry on a SEQUENCE error; and the SEQUENCE REP_TOO_BIG reply
that may itself exceed the grant.

The evidence controls rejected a different build, every missing kernel
function proof, a skipped caller, a missing report, a short capture, a
stale source, 50 missing callers, 36 missing source pairs, 6 missing
profiles, 18 missing trials, 40 missing writer and observer captures and
12 truncated reclaim files. Intact controls could not close loss. Both
reclaim peers lost the pending 4096 bytes; Linux returned to service and
GlideNFS did not. The private inspection script asserted a stale count of
1,189 unpaired rows. The recording's own report has 1,187, and every check
after that assertion passed when rerun with the count printed.

| Identity | SHA-256 |
| --- | --- |
| Source | `1247abd6b157fd52b7d73d8b33edb4e2a4adac4a1798059d5daf715bc3d6719c` |
| Server | `9ac0b938a36773d612899cb5f03dc82d08ee3419b7f8bda0f14510e4f05e99d6` |
| Verifier | `10e69d19947fc42c32fc63fa680a7e40d6a3e733496f2f9353cb9e14a31c5bc6` |
| Linux image | `7cea037020729ded30667b7002bdadd24ced6e4f93456f62ad2a3922d56b7cc3` (6.12.74+deb13+1-amd64) |

## Incomplete COMMIT recording at 1a6db70

Run `evidence-6jgoidd5` used the [recording procedure](duvet/README.md#recording-a-build)
with `GLIDENFS_RANGE_CUTS=1`. The 320 selected Rust tests passed and
Verus verified 47 functions. Both Linux fsync probes recovered both
blocks. The independent resend reader rejected the disconnect trial
before the storage cuts. It required exactly one explicit bind on
each boot. The rejected trial had zero on the first boot and one
after restart. The held trial had one on each boot.

Both CREATE_SESSION grants associated the two channels. Each boot
had a matching CB_NULL call and reply. The [corrected check](methodology.md#slot-progress-across-commit-retries)
reproduced all six resend traces from this run and the two preceding
recordings. It rejected a changed grant in every case. The original
recording remains failed. No verdicts transfer to the next build.

| Identity | SHA-256 |
| --- | --- |
| Source | `bd6f9cb727e36531cf868d0f2dfccf7aebbccd284c6de6339b8ddfb19642e553` |
| Server | `26ccad8c549ff9519737846b36621e1370e7f6ec60fb277d37bc6a43c6ab27f8` |
| Verifier | `10e69d19947fc42c32fc63fa680a7e40d6a3e733496f2f9353cb9e14a31c5bc6` |

## COMMIT channel boundaries

**Focused checks only.** Follow the [input](methodology.md#commit-input-boundaries)
and [reply](methodology.md#commit-reply-limits) checks. For the wire
case use the [72b6c4b server and kernel](#partial-commit-recording-at-72b6c4b)
and run the following with `CANDIDATE` set to its absolute path.

```sh
RUSTFLAGS=-Dwarnings cargo test --locked -p glidenfs-verify --features krb5i \
  --bin glidenfs-verify fixture::paired::live_ext4_commit_limits \
  -- --exact --ignored --nocapture --test-threads=1
```

Trial `971be58a8fc30c89` used debug harness SHA-256
`9c5b94ba81b21038d2d0d8451167afe6e0df430c48586db77a559fd27e3b5244`.
Both peers stopped at SEQUENCE on the 8196-byte request, replayed
serial 6 and accepted the 8192-byte correction at serial 7.
Neither changed the rejected WRITE's separate extent. The reader
rejected all 13 controls. The previous layout could mask a partial WRITE.

The new dispatcher checks passed ten request excesses, six fresh
reply envelopes and five cached retries. Counting the four-byte TCP
marker broke both Verus postconditions and returned 10067 instead of
success on the exact cached fit. Restoring the calculation verified
47 functions with zero errors. The two recovered prose spans and four
new pairs bring the inventory to 1,227 rows, 40 paired and 1,187
unpaired. The repeated grant rules retain their separate locations.

## Partial COMMIT recording at 72b6c4b

**30 of 39 server behaviors verified, 38 observed.** The new
[two-client trials](#concurrent-writeback-on-two-clients) brought the
number of distinct errors seen at COMMIT to 11 of 19 on each peer.
Each also returned two errors at SEQUENCE and STALE at PUTFH.
Five errors were unobserved on each peer. The seven client dispositions
remain separate.

On `72b6c4b` follow the [recording procedure](duvet/README.md#recording-a-build)
with `GLIDENFS_RANGE_CUTS=1`. Run `evidence-6t0nh7ow` on Linux
`6.12.74+deb13+1-amd64` used storage trial `87da9618384109d1`.
The recorder saved a partial result and exited nonzero.
`python3 -B verify/duvet/audit.py --offline` reproduced the same
worklist byte for byte. Raw artifacts stay private.

All 18 storage trials passed. Both peers lost 4096 uncommitted bytes
on the separate reboot trials, changed their verifiers before resend
and recovered the replacement bytes. Both real Linux client resend
cases passed. Each server passed 114 selected upstream cases out of
266 available. Verus verified 46 functions with zero errors.

Named results include 334 passes, 21 ignored cases, two blocked entries
for the paused tagged SEQUENCE comparison and one failure. Linux returned
success with the original verifier after a separate descriptor observed
the loss first. With the sync pending during the second WRITE, both
peers returned IO at COMMIT. Linux changed its verifier on fresh calls.
GlideNFS kept returning IO. The latter does not demonstrate an in-place
verifier change. The eight writeback trials used guest ext4.

Private-copy checks rejected all 13 truncated overlap artifacts and
ten missing or non-passing outcomes across the live case and Stateright
model. The [prior controls](#partial-commit-recording-at-d71f8ed)
also passed, including omissions of 47 callers, six profiles, 32 source
pairs, 18 storage trials and 40 writer or observer captures.

| Identity | SHA-256 |
| --- | --- |
| Source | `bcd13ebdb2949f334b1db96c8dc02196441596cf260e2576ceca6a6f4c78cbdb` |
| Server | `d79dcfdfcf65803514343f79ab6a022891b49c44570d3ca40690da7d66d290af` |
| Verifier | `10e69d19947fc42c32fc63fa680a7e40d6a3e733496f2f9353cb9e14a31c5bc6` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `d45f720c401ea1364dec7f82f5e1202e9982f77f9fcb4e8836bb9cf3294d6bf4` |

## Concurrent writeback on two clients

**Focused results.** Use the [delayed writeback commands](linux/README.md#delayed-writeback)
with the [d71f8ed release server](#partial-commit-recording-at-d71f8ed)
and Linux kernel. The focused harness used the debug test profile with
`RUSTFLAGS=-Dwarnings` and `--features krb5i`. Its executable SHA-256
was `2f56fb19d3f118ec858a9d7be2e3419f8d6cf910eb4f40609860887d6b340a62`.

In trial `49880bc5ad1b688f` a guest release marker split the GlideNFS
error message on the serial console. The controller timed out and the
reader rejected the incomplete exchange. The guest now writes the
server error to a separate file and emits it after both replies.
The release deadline remains five seconds.

Trial `131c52c596c08bc5` completed both [overlap cases](methodology.md#writeback-during-commit)
on each peer. The guest traced one ext4 sync spanning the other
client's WRITE in each case. The sync returned EIO. Direct reads found
the original zeros on the failed block and the second client's bytes
on the adjacent block or separate file. Every duplicate agreed.

| Error reaches | GlideNFS | Linux nfsd |
| --- | --- | --- |
| Pending COMMIT | IO, then IO on both clients | IO, then success with one changed verifier across both clients |
| Separate descriptor before COMMIT | IO on every COMMIT | Success with the old verifier despite confirmed loss |

The second row includes both open and closed cases in trials
`f33a31763af43a8f` and `57bf26afe63fe381`. The Linux test failed as
before. Independent reads checked all 28 artifacts, 55 existing controls
and 70 new controls. Stateright completed all 60 two-inode histories.
A control hiding the queued COMMIT error failed. This profile leaves
the delayed GlideFS error path and in-place verifier rotation open.

## Partial COMMIT recording at d71f8ed

**30 of 39 server behaviors verified, 38 observed.** The four additional
verdicts since [b03e7bc](#partial-commit-recording-at-b03e7bc) cover
outstanding writes on the selected file, synchronizing dirty data,
synchronizing associated metadata and changing the verifier on restart
with possible loss. They apply to the cases and assumptions in the
worklist. The 19 error conditions and seven client dispositions are
tracked separately.

Run `evidence-nu19jcy4` used Linux `6.12.74+deb13+1-amd64` and storage
trial `3ba757168fafbaa2`. Follow the [build recording procedure](duvet/README.md#recording-a-build)
on `d71f8ed` with `GLIDENFS_RANGE_CUTS=1`. The recorder exited nonzero
with a partial result. Running `python3 -B verify/duvet/audit.py --offline`
again reproduced the worklist byte for byte. Raw artifacts stay private.

All 18 storage trials passed, including the earlier timeout cases.
After the held sync resumed, GlideNFS validated poll two in 10.409 ms
and Linux poll three in 20.789 ms. In separate reclaim trials each peer
lost all 4096 uncommitted bytes. Each returned a different verifier
before resend and recovered the replacement bytes after FILE_SYNC4.
The [earlier timeouts](#incomplete-commit-recording-at-0fee22f) remain
unexplained.

GlideNFS returned 11 distinct errors at COMMIT and Linux returned 10.
Both returned two other errors at SEQUENCE and STALE at PUTFH.
The eight checked writer and observer sessions lacked persistence.
The [DEADSESSION decision](methodology.md#dead-sessions) excludes only
those sessions and gives no credit for exercising persistent replay.

The named results include 332 passes, 21 ignored and two blocked entries
for the paused tagged SEQUENCE comparison. Linux delayed writeback
failed again. Linux returned success with the old verifier after observed
loss. GlideNFS returned IO. Each peer passed 114 selected upstream tests.
Verus verified 46 functions with zero errors.

The storage reader ran 76 rejection controls and 12 positive controls.
On private copies, the evidence checks rejected a different server,
stale source, missing proofs, a skipped caller, a missing report and a
short capture. Removing each of 47 named caller results, six profiles,
32 source pairs, 18 storage trials and 40 writer or observer captures
prevented acceptance. Twelve truncated reclaim artifacts failed readback.
Marking either write intact withheld the loss verdict.

| Identity | SHA-256 |
| --- | --- |
| Source | `9b41e09a904595f83acb7c04361e64f985909e808a4f934f896c9b26a4993e68` |
| Server | `bb10435eeff98498948e070855457cd56f9f9f6115ef3204e3857fb041058cbd` |
| Verifier | `10e69d19947fc42c32fc63fa680a7e40d6a3e733496f2f9353cb9e14a31c5bc6` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `bfdf6062d17131123910ca0a9e5d9d27ca1c039c2457b84ee6c818e9afe51606` |

## Focused suffix recovery

Run `501c3daea9648705` used the [0fee22f server and GlideFS](#incomplete-commit-recording-at-0fee22f)
with the same eight-second socket limit and a debug verifier. Its
source SHA-256 was `9b41e09a904595f83acb7c04361e64f985909e808a4f934f896c9b26a4993e68`.
The verifier SHA-256 was `63c47af0a99456bee6b2ad0cb466a9d3ede00f0859c97fc083885774aae2b176`.
Build with `RUSTFLAGS=-Dwarnings cargo build --locked -p glidenfs-verify --features krb5i`
and use the [suffix-commit pair](linux/persistent.md#commit-range-recovery).

Both peers passed. The sync intervals were 8.015 ms on GlideNFS and
45.953 ms on Linux. These single samples cannot explain the earlier
timeout. Two passes of the independent reader over each capture and recovered image
agreed. Both recovered bytes [1040421, 1048576) and the new mtime.
The candidate reader accepted old, mixed and new prefix data. It
rejected six changes covering both suffix endpoints, the untouched
guard, corrupt prefix data, nonzero count and unchanged mtime.

The previous verifier rejected `suffix-commit` as unknown. All nine
pairs now have a focused mode. All 104 active verifier tests and 202
Python tests passed. The verifier suite ignored 32 tests. Formatting
and verifier Clippy passed. A shell control substituted the storage
commands and checked normal and held failures and successful cuts.
Only the failure branches requested diagnostics after the RPC. The
full recording remains open.

## Incomplete COMMIT recording at 0fee22f

**17 of 18 storage trials passed.** Run `evidence-2273bnv5`, storage
trial `4eee05052fe4d583`, used Linux `6.12.74+deb13+1-amd64`. Repeat
the [recording procedure](duvet/README.md#recording-a-build) with
`GLIDENFS_RANGE_CUTS=1` on `0fee22f`. The recorder exited nonzero.
Reclaim did not run. Offline regeneration reproduced the incomplete
worklist byte for byte. No verdicts attach to this recording.

Both peers completed two UNSTABLE4 writes at XIDs 8 and 9, followed
by GETATTR and GETFH. The final XID 11 was SEQUENCE, PUTFH,
COMMIT(1040421, 0), GETFH. Linux returned success and recovered the
required suffix. The GlideNFS capture ends with the request. The
client hit EAGAIN waiting for the reply with its eight-second socket
timeout. The diagnostic trace recorded one ext4 sync on inode 14,
from guest uptime 15.720023 to 24.259606 seconds, returning zero.
That 8.539583-second interval exceeded the configured timeout.
The guest and client clocks are separate. No reply or recovered bytes
were observed for this case. The trace cannot identify the cause of
the slow sync.

Both peers passed blocked, selected, shared and linked COMMIT. After
resuming the blocked sync, GlideNFS validated poll 14 in 133.411 ms and
Linux validated poll 2 in 10.856 ms. Preserve the [earlier timeout](#incomplete-commit-recording-at-54181aa).
The named test results include 329 passes, 21 ignored, two blocked
entries for the tagged SEQUENCE comparison and the Linux delayed
writeback failure. Both peers passed 114 selected upstream cases.
Verus verified 44 functions with zero errors.

| Identity | SHA-256 |
| --- | --- |
| Source | `8cd93ea2673e26ab5d857fc11a9075fef747c0271b8e32d7cddf5235612686c2` |
| Server | `db2b54e123b358a3fca73a85af057aa7e0ec3314011a8bce50b90deb5e320361` |
| Verifier | `b734a5768f683514a8962164695120024a45fe76bd50ab4a1f7b1e8040a5cb50` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `32e1276f674c1233df599d397ae14a39705b04839565e4dd016e905c5126fa84` |

## COMMIT errors by peer and session grants

**Focused checks only.** Source SHA-256
`15052b2663e0c54c1f394a61ec544530220a291e351840b6d54679fc37b06bec`. Run
`python3 -B -m unittest discover -s verify/duvet` and
`cargo test --locked -p glidenfs-kernels --test commit -p glidenfs --lib --features glidenfs/krb5i`.
All 202 Python checks, 181 active server tests and nine kernel tests
passed. Five server tests were ignored. Formatting and Clippy passed.
Verus verified 46 functions. Allowing PERSIST through the mask in a
disposable copy failed verification. Removing the grant proof from the
report failed evidence validation.

Replaying the 0fee22f COMMIT captures from `evidence-2273bnv5` with
the new reader reproduced all previous fields plus the eight session
negotiations and six controls. No writer or observer in the two paired
profiles requested or received PERSIST. The Rust caller separately
requested it. Of 19 statuses, GlideNFS returned 11 at COMMIT and Linux
returned 10. IO occurred only on GlideNFS. Both returned two other
statuses at SEQUENCE and STALE at fresh PUTFH. These counts describe
the replayed profiles. Neither the replay nor a disposition for the
eight sessions establishes a new combined verdict.

Four recovered prose passages and the §18.36.3 grant pair brought
the inventory to 1,225 rows with 36 exact pairs. Removing only these
additions reproduced both previous inventory and link digests.

## Linked extension and held sync

**Focused checks only.** Use the [storage setup](linux/persistent.md#commit-range-recovery)
with the 54181aa release server and GlideFS below. Build the verifier
with `RUSTFLAGS=-Dwarnings cargo build --locked -p glidenfs-verify --features krb5i`.
Use the `linked-commit` and `blocked-commit` profiles. The verifier
source digest was `8cd93ea2673e26ab5d857fc11a9075fef747c0271b8e32d7cddf5235612686c2`.
The debug verifier SHA-256 was
`f7c91bc835f2d49bf3fcacbf20ad583a7ddbe093a2334c64df265cfdef9b48bb`.

The original guest notification timed out on both peers in trial
`e9ce19295c9f7108` before the extension. The driver now uses the
existing observation channel. In `201beb9714bdccb3` both peers showed
link counts 1, 2, 2. Each recovered image contained the 4096-byte
extension, the preceding zero gap and two names for inode 14 with
the exact post-WRITE size, mode, owner, group, mtime and ctime.
Each trace recorded one full sync on that inode after LINK. Independent
readback agreed twice and rejected five changed inputs per peer.

In `9fd24c18af7c20c9` the original connection had no queued response
at the held sync sample. Each reconnect got SEQUENCE DELAY. Both
clients validated success within the unchanged three-second window.
Both recovered the extension. Repeated readings agreed. The candidate
reader rejected eleven changed inputs. This run does not explain or
replace the [earlier timeout](#incomplete-commit-recording-at-54181aa).

| Case and peer | Resume to validated reply (ms) | Capture through observed storage exit (ms) |
| --- | ---: | ---: |
| Linked Linux | N/A | 175.809 |
| Linked GlideNFS | N/A | 150.775 |
| Blocked Linux | 21.049 | 150.727 |
| Blocked GlideNFS | 10.758 | 175.925 |

Exit observations include controller polling. These intervals measure
the test procedure. Local checks passed with 103 verifier tests (32
ignored), 191 Python tests, formatting, Clippy and the offline audit.
The combined build still needs all eighteen cuts and reclaim.

## Incomplete COMMIT recording at 54181aa

Run `evidence-cxocqmo_`, trial `6f3077c584b1e9a5`, passed 15 of 16
storage cases. The candidate's blocked whole-file COMMIT missed the
three-second deadline. No validated storage cut followed for this case.
The controller completed the other trials, including both selected-file
cases, then stopped before reclaim. The [offline audit](duvet/README.md#recording-a-build)
reproduced the incomplete worklist byte for byte. Repeat at this revision
with `GLIDENFS_RANGE_CUTS=1`.

The candidate capture has 300 exchanges. The 4096-byte UNSTABLE4
write succeeded. After reconnect all 293 calls matched the original
except for XID. Each reply stopped at SEQUENCE with DELAY. One preceded
resume. The remaining 292 polls took 3,000,064,872 ns. Both held
snapshots and the final trace identify one ext4 sync entry for inode
14, with no exit or lost trace entries. Between the second held
snapshot and the final observation, completed device writes increased
from 14 to 16. Flush completions stayed at three and one request was
outstanding at both observations. The storage VM reported RESUMED.
This locates the unfinished sync. It does not establish a cause for
the delay. On Linux the sync took 86,846 μs and the retry succeeded
after two polls in 10,498,669 ns.

The mounted two-client checks, 114 upstream cases per peer, simulated
restart and both Linux client resends passed. The delayed-writeback
difference persisted. The recorded test roster had 326 passes, 21 ignored,
two blocked entries and one Linux failure. Verus verified 44 functions.
These totals do not establish a COMMIT verdict.

| Identity | SHA-256 |
| --- | --- |
| Source | `dec1aa430d72a626538cc0e4b00a900e205d7154f34293ff583dfbcb49bd08ca` |
| Server | `27ecd8006135c72255cfcc9c1a1275d4bb79c55683d2fe6e83d8d679b5f03ebf` |
| Verifier | `f6b044e82ea42eb859537b041142d9b0413ef40658f8959ef82bb36244605c2d` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `445b89da0c2e2ee91b6c849ccc36355d9f9a6545c2c0ee8d83d33e7df7fc18d0` |

## Persistent write verifier epochs

**Focused checks only.** Trial `epint.Bnj6X56J` used Linux
`6.12.74+deb13+1-amd64` and the debug server built with
`RUSTFLAGS=-Dwarnings cargo build --locked -p glidenfs --features krb5i,fixture`.

| Identity | SHA-256 |
| --- | --- |
| Source | `dec1aa430d72a626538cc0e4b00a900e205d7154f34293ff583dfbcb49bd08ca` |
| Server | `3d30f29ab16f7c2c4bd20f755cec9dc2f4396ac396af9e44da4a4e8c823e537d` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |

At f87e37b a recovery server reached READY with no epoch record. This
build refused startup. Two exports without client snapshots each
advanced from 1 through 9 across nine starts. All nine competing
launches failed. A restrictive umask (0277) exposed a file mode failure.
Setting permissions on the newly created staging descriptor fixed it.
The [signed restart tests](kerberos.md#revocation-across-restart) passed.
Injecting a sync failure at either the staging file or the parent
directory stopped startup before READY.

The [three-start check](restart.md#three-instance-recording) validated
23 exchanges and rejected 19 changed inputs. All three verifiers gave
the same mask after removing the start number. In the separate
[persistent reclaim trial](linux/persistent.md#commit-after-reclaim)
both peers lost the 4,096 unstable bytes. After reclaim, READ and the
backing file showed the original bytes before resend. The verifier
changed and FILE_SYNC4 restored the write. The candidate's epoch was
1 before the interruption, still 1 after recovery before reattachment,
and 2 after startup. Two offline readings agreed byte for byte and
rejected 21 altered inputs per peer.

Verus checked 44 functions with zero errors. Removing any of the three
epoch proofs failed evidence validation. Stateright checked 156 histories
of up to three interruptions from both zero and near exhaustion using the
production counter and encoding functions. Publishing at rename allowed
reuse in the negative control. Local tests passed (180 server library,
100 verifier and 181 Python). Five server and 32 verifier tests were
ignored in those Rust runs.

These checks assume one writer and no rollback of synced state. See the
[provisioning and migration limits](restart.md#server-contract). They
do not establish non-restart loss handling, uniqueness on ephemeral
exports or a combined release verdict.

## Incomplete COMMIT recording at f87e37b

Run `evidence-7xs7xi5z`, storage trial `6dec12cdf55c381e`, stopped
before reclaim. Fifteen of sixteen storage trials passed. Linux
SelectedCommit returned EAGAIN. The observer capture contains eight
complete exchanges and the call for XID 9, SEQUENCE, PUTFH, COMMIT(0, 0)
and GETFH, without a reply. Both writer captures contain seven complete
exchanges. The driver saves the call before sending and sets eight-second
socket read and write timeouts. The capture cannot distinguish a send
failure from an incomplete reply. No validated storage cut followed.
The cause remains unresolved. Offline readback reproduced the incomplete
worklist.

With the same two executables and unchanged timeouts, the
[focused rerun](linux/persistent.md#commit-range-recovery) passed on
both peers in trial `9a9cb92b0cda77b9`. Independent readback rejected
16 changed inputs and accepted three allowed outcomes for the other
file. Neither this rerun nor the 15 previous passes can supply a
combined verdict. Use the [full recording](duvet/README.md#recording-a-build)
at `f87e37b` with `GLIDENFS_RANGE_CUTS=1` to repeat the check.

| Identity | SHA-256 |
| --- | --- |
| Source | `ad03521f0861236a433785c6f1f47ecdf4aec0cae54d3a02f7a723f6fc80b05d` |
| Server | `7afda66bf0e843e50de1171b36ff244407dc4a6e49a92b663454df058d0da2ef` |
| Verifier | `e87bbfd9865158cddf29f130f54e2cdf1e81a825066106c2466ea0421fa83682` |
| Results | `0746fd07588ed95e856b7874d605bc51021fe4b928b51495560164a7ecb07688` |

## Two dirty files and one COMMIT

**Focused checks only.** Run the [selected-commit case](linux/persistent.md#commit-range-recovery)
with the b03e7bc release server and GlideFS below and the debug verifier
built with `cargo build --locked -p glidenfs-verify --features krb5i`.
Trial `881f6ab02d256d77` used verifier SHA-256
`4eea0e96e5771eb3d3923fffd31aedaaa10c1a4be214837e19dea4448b1e4e79`.

Both servers acknowledged full UNSTABLE4 writes to different files.
A third client committed only `data`. Both traces contained a successful
sync on inode 14 and none on inode 13. After recovery, each file named
`data` held the new block, zero tail and exact post-write modification
time. All 31 bytes of `item` retained their original values on both peers.
The [reader](duvet/commit_range.py) accepted old, mixed and new item
contents and rejected 16 changed inputs. It reproduced all 14 earlier
trial results and rejected that roster for the new profile.

All 176 Python checks, 176 active library tests and 99 active verifier
tests passed. Five library and 32 verifier tests were ignored in these
local runs. Formatting and workspace Clippy passed. Removing the new
pair at 1123474 reproduced the previous Duvet link digest. The 1220 rows
now include 33 exact pairs. Only a fresh combined run can attach the
new verdict to this build.

## Partial COMMIT recording at b03e7bc

**26 of 39 verified, 38 observed.** The two new verdicts cover a clean
file and an empty flush after loss. All fourteen storage cuts passed.
After the blocked sync resumed, GlideNFS validated the first poll in
0.361 ms and Linux the third in 21.091 ms. In the separate
[reclaim pair](linux/persistent.md#commit-after-reclaim), both peers
lost all 4096 UNSTABLE bytes. Both returned success, a changed verifier
and the original handle before resend. READ and the recovered image
agreed before and after the FILE_SYNC4 resend. This establishes two
observed changes. Verifier uniqueness across starts remains open.

Use the [recording commands](duvet/README.md#recording-a-build) on
`b03e7bc` with `GLIDENFS_RANGE_CUTS=1`. The recorder exited nonzero
with a partial result. Of 19 error conditions, 11 reached COMMIT and
two stopped earlier. There were 319 passes, 21 ignored, two blocked
entries for one reference comparison and one failed Linux delayed
writeback comparison. Both peers passed the selected 114 of 266
upstream cases. Verus verified 39 functions with zero errors.

Offline readback produced an identical worklist. Controls rejected a
different server, stale source, skipped caller, missing report, short
capture and individual proof omissions. Removing any of 33 caller
results, six live results, 28 pairs, 14 trials or 34 shared captures
prevented the affected verdicts. Twelve truncated reclaim artifacts
were rejected. Marking either peer's write intact withheld the loss
verdict.

Run `evidence-ee_pfkez` used Linux `6.12.74+deb13+1-amd64` and storage
trial `6606ebc79ada047c`.

| Identity | SHA-256 |
| --- | --- |
| Source | `24730bd68f913d683e21d23a0147ad3eec16eda667e6f96cc627d4b02614581f` |
| Server | `4d0a4295f97416afb6b7ea933b2023bce3ea78815602fa74823de1e5dbb3a419` |
| Verifier | `deb4b76adb030a315f4618f84fb91fcbcee934234bac608376924bac182902ba` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `d68e0c7be07ebbb53ac44a085c192f90f0e3de79bb72043a28017d59c11d581e` |

## Empty COMMIT controls

**Focused checks only.** The [independent sync and reattachment test](methodology.md#empty-commit-after-recovery)
passed. All 175 active library tests and 169 Python checks passed.
Five library tests were ignored. Formatting and workspace Clippy passed.
Removing the three new annotations reproduced the previous link digest.
The inventory is unchanged with 32 of 1220 exact pairs. The recorder
now rechecks the separate Stateright invocation against its executable,
exit status, result and history counts. Changing these in isolation
prevented acceptance. Fresh build evidence is required for both clean
COMMIT and the empty flush after actual loss.

## First COMMIT after persistent reclaim

**Focused check only.** Use the [paired reboot commands](linux/persistent.md#commit-after-reclaim)
with the ff78125 release server and GlideFS executable. The first Linux
attempt in `recl.0Nm1sMoH` stopped at the reclaimed OPEN. Linux granted a
write delegation and requested immediate recall. The driver had assumed
OPEN_DELEGATE_NONE. The [updated client](restart.py) returned the
delegation before RECLAIM_COMPLETE. The independent reader also checks
the returned stateid. See [§18.16.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.3).

In `recl.hrTfJ3YW`, Linux and GlideNFS each lost the entire 4096-byte
UNSTABLE overwrite. The first COMMIT after reclaim returned success,
a changed verifier and the saved handle. Both the independent disk image
and READ showed the stable baseline. After FILE_SYNC4 resend and COMMIT,
READ and the unmounted image showed all 4096 replacement bytes. Both
recoveries preserved inode, size, ownership, mode, untouched bytes and
the other file. The Linux client fixture and this wire driver are separate.

The reader rejected 21 wire changes for Linux and 20 for GlideNFS.
A second read produced identical JSON. Twelve truncated records and
a wrong kernel digest were rejected. All 167 Python checks passed.
This supplements the existing simulated loss test. A fresh combined
recording is needed. Two changed verifier samples cannot establish
uniqueness across server starts.

## Partial COMMIT recording at ff78125

**24 of 39 verified, 38 observed.** All fourteen storage trials passed.
Four new verdicts cover the requested extent, start at zero, count zero
through EOF and whole file. The [single observer](#single-observer-after-sixteen-writers)
recovered the sixteen blocks and gaps on both peers. After storage
resumed, Linux validated the blocked request in 0.276 ms on the first
poll and GlideNFS in 20.739 ms on the third. Eleven of 19 errors reached
COMMIT. Two more stopped earlier.

Use the [same commands](#partial-commit-recording-at-631eb69) on
`ff78125`. The roster counted 318 passes and 21 ignored. Linux failed
the delayed writeback comparison. Both entries for the paused reference
comparison stayed blocked. The recorder returned nonzero with
`partial recording saved`. Verus verified 39 functions with zero errors.

Offline readback regenerated the identical worklist. Controls rejected
a different server, a changed source byte, a skipped caller, a missing
report, a short capture and 20 individual proof omissions. Removing
each of 31 caller results, six live results, 27 pairs, 14 trials or
34 shared captures also prevented the corresponding verdicts.

Run `evidence-6o8x_8wn` used Linux `6.12.74+deb13+1-amd64` and storage
trial `33f08334159f133a`.

| Identity | SHA-256 |
| --- | --- |
| Source | `af6e07428924e018b12dbd538087673ed200362ee489d34802abc084315c339c` |
| Server | `bff7f2599075da1c9fcf28a1294f7559e56e6410d9f6798a9a537245b0c48b21` |
| Verifier | `deb4b76adb030a315f4618f84fb91fcbcee934234bac608376924bac182902ba` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `c98ca7261fac335991b9e495a92a1d75e9da3380bf475c39b8a1a8ad459089bb` |

## Single observer after sixteen writers

**Focused check only.** Run the [shared case](linux/persistent.md#commit-range-recovery)
with the aaa117d release server and the debug verifier built with
`cargo build --locked -p glidenfs-verify --features krb5i`.
Trial `5961b44334aa09bc` used the same GlideFS executable as aaa117d.
The verifier SHA-256 was
`25a399c04b50308a7aa1834a0afd4fddf375c0a0b544521ef9779a88d09ac298`.

Each peer returned 16 full UNSTABLE4 writes on separate sessions.
Only the observer issued COMMIT. Linux and GlideNFS recovered all
16 blocks, the zero-filled gaps and the exact modification time after
storage VM loss. The [reader](duvet/commit_range.py) checked 17 captures
per peer and rejected all 17 changes to the candidate case. It also
reproduced all twelve individual ce5718e trials and rejected their
combined roster because it lacked the shared pair.

155 Python checks, 174 library tests and 98 verifier tests passed.
Five library and 32 verifier tests were ignored. Formatting and workspace
Clippy passed. Duvet paired four additional source blocks for 31 of 1,220.
A new combined recording is required before assigning the four extent
verdicts. The [method](methodology.md#one-commit-after-sixteen-writers)
explains the scope of the storage and concurrency checks.

## Partial COMMIT recording at aaa117d

**20 of 39 verified, 38 observed.** The [verifier and slot checks](#verifier-and-slot-controls)
added eight decisions covering continuity, slot progress, both cache modes,
cached success and error, and reply limits. Eleven of 19 errors
reached COMMIT. Two more stopped earlier. Use the [same commands](#partial-commit-recording-at-631eb69)
on revision `aaa117d`. Recording exited nonzero with `partial recording saved`.
Offline readback regenerated the same worklist byte for byte.

The roster counted 318 passes and 21 ignored. GlideNFS passed the delayed
writeback comparison. Linux failed it again. Both entries for the paused reference comparison
remain blocked. Verus verified 39 functions with zero errors. Stateright
passed replay, two restarts and 174 batch histories. Each peer passed 114
of 266 upstream cases selected for this run and both mounted profiles.
Both Linux resend scenarios restored both blocks during fsync.

Run `evidence-po95gy77` used Linux `6.12.74+deb13+1-amd64`.
All twelve persistent trials passed in `d42274d37b3c6f9f`.
After resume the held syncs validated in 21.172 ms on the third poll for
Linux and 10.455 ms on the second for GlideNFS. The three-second deadline is unchanged.

| Identity | SHA-256 |
| --- | --- |
| Source | `96e09894ee7912d1f4297e1c55de6a9ed0449fdfd4ae25158b40198854d3953b` |
| Server | `3f5dcbb9ad9a541fc3a973264e9e29d2a07583c3dfd2db03aacb26e0429c8689` |
| Verifier | `5e9752006299105dc7f357855d752b3423f483c3395e796f9aa7f2781971077f` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `762f03d4ccb2e06b35d19787b0197d4747bf2d148d42ba98714c074c7edfa05d` |

The controls rejected a different server, a one-byte source edit,
a skipped caller, a missing decoder report, a truncated capture and
18 individual missing function proofs. The twenty decisions rejected
individual omissions across 25 callers, six live results and 23 source pairs.

## Verifier and slot controls

**Focused checks only.** Duvet added four previously unkeyed channel
sentences. Ten new pairs brought the total to 27 of 1,220. Removing
the new locations reproduced each preceding inventory and link digest.
The [continuity decision](methodology.md#commit-verifier-scope) leaves
the second obligation in the same sentence open.

In disposable copies, changing the WRITE verifier alone failed the
two-file test. Reusing a constant across volume constructions failed
the repeated-draw test. On 631eb69 captures, the previous reader missed
48 changed verifier values and 48 changed stability levels outside the
central windows. The new reader rejected each change. Changing one
verifier byte at a time in 216 successful WRITE and 188 successful
COMMIT results produced 404 rejections. The three-start decoder also
rejected nine consistently substituted lock grants. The original
ce5718e captures matched after excluding the four new controls and
the new reply counts. The restart report matched byte for byte.

Standalone Verus verified 15 session replay functions. Removing the
buffer clear or dropping the suffix separately failed verification.
The [Stateright replay model](replay.md) passed using the production
storage helper. Eight kernel tests, 174 library tests, 98 verifier tests
and 149 Python checks passed. Five library tests and 32 verifier tests
were ignored. Formatting and workspace Clippy passed. This source
requires a new recording before any live verdict can attach.

## Partial COMMIT recording at ce5718e

**12 of 39 verified, 38 observed.** The [request and stateid checks](#request-and-stateid-controls)
added five verdicts to the seven verified on 631eb69. Eleven of 19 errors
reached COMMIT. Two more stopped earlier. Use the [same commands](#partial-commit-recording-at-631eb69)
on revision `ce5718e`. Recording exited nonzero with `partial recording saved`.
Offline readback regenerated the same worklist byte for byte.

The roster counted 313 passes and 21 ignored. The Linux delayed writeback
comparison failed again. Both entries for the paused reference comparison
remain blocked. Verus verified 38 functions with zero errors. Stateright
passed replay, two restarts and 174 batch histories. Each peer passed 114
of 266 upstream cases selected for this run and both mounted profiles.
Both Linux resend scenarios restored both blocks during fsync.

Run `evidence-y46otjga` used Linux `6.12.74+deb13+1-amd64`.
All twelve persistent trials passed in `7511e99804941880`.
After resume both held syncs validated on the first poll, in 0.326 ms for
Linux and 0.345 ms for GlideNFS. The three-second deadline is unchanged.

| Identity | SHA-256 |
| --- | --- |
| Source | `daa33ac7c84fed67c556bba984c2426078cb6962cb1a80dac1fa17f52d67c874` |
| Server | `b36b072f58b1e4d326cf47acf5fd4742c17bf8beadee9a22c82e4dd20454d328` |
| Verifier | `1a9c5a8da96da77895d4700f22eae587cf5649258a640b2927b57a302468bb21` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `1c1e989c16b63367dd5aec528766b4f817eda426f9fc679cc91ad2996ccd570d` |

Repeat the preceding controls using the 631eb69 server as the wrong
candidate. Also remove the `session_replay::admit_request` and
`session_replay::reserve_fragment` proofs separately. All ten changes
were rejected. The twelve decision checks also rejected 32 individual
omissions across 13 callers, six live results and 13 source pairs.

## Request and stateid controls

The new COMMIT decisions cover the current stateid and four aspects of
[request admission](methodology.md#commit-input-boundaries). Duvet gained
four previously unkeyed sentences and six pairs, including two existing
extractions. Removing only these additions reproduced the previous
inventory and link fingerprints. There are 1,216 rows, 17 paired and
1,199 unpaired. The recommendation to report the crossing operation
remains open. The tested server checks both grant limits before WRITE.

Standalone Verus verified 14 session replay functions. Counting the
four-byte marker as content broke the fragment postconditions. Seven
kernel tests, 170 server library tests, 98 verifier tests and 144
Python checks passed. Five library tests and 32 verifier tests were
ignored in these focused runs. Formatting and workspace Clippy passed.
The [disjoint extension case](methodology.md#commit-batch-histories)
tested visible data and batch selection during one interleaving.

On private copies of the four 631eb69 writer streams, change the final
verifier byte in each of 32 new WRITEs after reconnect and the subsequent
COMMIT, one result at a time. The earlier independent decoder accepted
all 132 changes. The updated decoder rejected all 132. The original
reports match apart from two added controls for fresh WRITE and COMMIT.
This checks the decoder only. It gives the changed build no live verdict.

## Partial COMMIT recording at 631eb69

**7 of 39 verified, 38 observed.** The second offline audit regenerated
the same worklist byte for byte. The decisions cover arguments, success
and error payloads, filehandle preservation, continuation, stopping and
terminal status. Eleven of 19 errors reached COMMIT. Two more occurred
at an earlier operation. The pilot stays open.

Use the [recording setup](duvet/README.md#recording-a-build) on revision
`631eb69`. With cached inputs, run the following commands separately.

```sh
GLIDENFS_RANGE_CUTS=1 TMPDIR=/dev/shm python3 -B verify/duvet/audit.py --offline --record
python3 -B verify/duvet/audit.py --offline
```

Recording exited nonzero with `partial recording saved`. The paused
[reference comparison](#partial-recording-at-983dfe1) accounts for
both BLOCKED entries. The [Linux delayed writeback](#returning-to-service-after-ext4-writeback-loss)
comparison failed again. The roster has 310 passes and 21 ignored.
Verus verified 36 functions with zero errors. Stateright passed replay,
two restarts and 174 terminal batch histories. Both peers passed both
mounted profiles and 114 selected pynfs cases out of 266 available.

Private run `evidence-cf_7th2b` used Linux `6.12.74+deb13+1-amd64`.
All twelve persistent trials passed in `955a23a9ec3c76b9`.
Each held sync had one outstanding guest block I/O in both observations
and none in the final sync snapshot. After resume Linux validated in
21.045 ms after two DELAY replies and GlideNFS in 31.412 ms after three.
The deadline remained three seconds. The earlier timeout remains open.

| Identity | SHA-256 |
| --- | --- |
| Source | `7a3a5c7bd20c576b5215c0a300a2601ffc3bb73be79cc49f69cab54cd6bfbcf5` |
| Server | `39b49eec3a156aca36d3857f78faffa83aa3fd531145dba629f32bdb82cd4726` |
| Verifier | `1a9c5a8da96da77895d4700f22eae587cf5649258a640b2927b57a302468bb21` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `fb3dec2e955d46ecc478dc30fd9f9bf83f45f497969f40b91ebe850917016b32` |

On private copies, repeat the [argument controls](#commit-recording-at-c5fa7ff)
with the c5fa7ff server as the wrong build. Remove each of
`commit::after_args`, `commit::append_verifier` and
`reply::finish_operation` separately from the proof report. The reader
rejected all eight changes including stale source, skipped caller,
missing report and truncated capture. Starting from the validated data,
remove each of ten required caller results, five live results and seven
source pairs separately. The decision functions rejected all 22 omissions.

## COMPOUND dispatch controls

[COMMIT completion](methodology.md#commit-completion-inside-compound)
adds three unkeyed AUTO rows and six locations to Duvet. The previous
fingerprints match after excluding exactly these rows and reverting
the adjacent error-arm line. The 1,201 unpaired rows are unchanged.

Standalone Verus verified four functions in reply.rs with zero errors.
Preserving the suffix on failure, returning the wrong count and allowing
continuation after failure each failed a postcondition. Six COMMIT
kernel tests, 168 server library tests, 98 verifier tests and 142
Python checks passed. Five server and 32 verifier tests were ignored
in this focused run. Formatting and workspace Clippy passed.
No wire verdict follows from those checks.

## Partial recording at 983dfe1

**Failed before attachment.** Private run `evidence-b2dgsqhp` recorded
297 passes, 31 ignored, one incomplete test and 35 Verus functions
verified. The reference guest faulted during the paired tagged SEQUENCE
comparison. The client stopped without a complete reply. The candidate
half never ran. The worklist correctly fell back to inventory only.
No inference about GlideNFS or the cause of the guest fault follows.

The live comparison is paused. Keep the original logs private and
retain the earlier failed comparisons. The [recorder](duvet/README.md#recording-a-build)
can still check independent cases. Its partial results cannot close
the pilot or substantiate either side of the missing comparison.

## COMMIT success payload and filehandle controls

The [success payload](methodology.md#commit-success-payload) module
passed standalone Verus with seven verified and zero errors. Substituting
eight zeros failed its equality assertion. Restoring the previous append
line alone restored the previous Duvet link fingerprint. No RFC locations
changed. A clean Cargo target passed four kernel tests and 166 library
tests, including [handle preservation](methodology.md#commit-with-a-saved-filehandle)
and [lease renewal](methodology.md#a-sequence-error-larger-than-the-grant).
Five library tests were ignored. Formatting, Clippy and 139 Python tests
passed. The offline audit correctly detached the previous recording
when the source changed. These focused checks supply no new live verdict.

## COMMIT recording at c5fa7ff

**Pilot open.** The [combined profile](#commit-recording-at-5a299eb)
on Linux 6.12.74+deb13+1-amd64 produced private run `evidence-42qr3yig`,
storage trial `b5308fcf37d252a4`. Reuse the setup and recording
commands there with revision `c5fa7ff`.

| Identity | SHA-256 |
| --- | --- |
| Source | `acb34b24cd3b5587f7915028134c8f8f7b84262c375bf556f8ca8487af867ed2` |
| Server | `8e5d55755c7282d3ae90a3f5386ed35ffd07bcaaa314892a055d9a87e43daba8` |
| Verifier | `31293189f8dbef8bd1252be723c72a6aaf4cfe51b0ab759fb1683d1cf3616c36` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `1e59e336ab8728574a5c1fcea668630a4743f27262c274ea8f89d8de820fcced` |

The second offline audit reproduced the worklist byte for byte.
The first build-specific verdict covers [argument framing](methodology.md#commit-input-boundaries).
Of 39 behaviors, 38 have observations and one has a verified verdict.
Eleven of 19 errors reached COMMIT directly. Two more stopped at SEQUENCE.

Recheck the original before each control. On private copies, changing one
source byte or supplying the 5a299eb server failed `evidence.current`.
Removing the named `commit::after_args` proof from the report failed
`proofs`. Marking the caller skipped in tests.xml failed `recheck_tests`.
Deleting args.json and separately truncating the candidate client.wire
by one byte each failed `recheck` for args. No original was changed.

The recorder counted 305 passes, 21 ignored and two failed comparisons.
Verus verified 34 functions with zero errors. Stateright passed replay,
two restarts and 174 terminal COMMIT histories. Both servers passed
114 of 266 upstream cases selected for this run and both mounted client
profiles. Both Linux client recovery scenarios restored both blocks.
The [tagged SEQUENCE](#commit-serial-after-a-size-error) and
[delayed writeback](#returning-to-service-after-ext4-writeback-loss)
Linux failures reproduced. GlideNFS accepted corrected serial 2 and
returned IO after writeback loss.

All twelve persistent trials passed including both second interruptions.
Both blocked trials had one outstanding guest block I/O at each of the
two held snapshots and zero at the final sync snapshot. Both completed
on the third poll after two DELAY replies. Resume to validation took
20.924 ms for GlideNFS and 21.138 ms for Linux, under the unchanged
three-second limit. These counters describe the entire guest disk.
The earlier timeout remains unexplained.

## COMMIT argument proof control

Verus verified 34 functions with zero errors, including the production
[argument decoder](methodology.md#commit-input-boundaries).
Changing the split to 11 bytes in a private copy failed both
postconditions and let the 11-byte caller case return success instead
of BADXDR. Reusing that temporary Cargo target across checkouts then
ran the old binary even with correct source. Four tests failed. After
removing the two affected packages from that private build cache,
Cargo rebuilt both. All 165 executed library tests passed, five were
ignored and Clippy passed. The combined recorder builds each source
copy in a fresh directory. These local controls alone do not attach
a verdict to the worklist.

## Linux error conversion and overlapping writes

On `91040af` both new Linux conversion tests failed. ESTALE (116 on
this host) produced IO, while ECOMM (70) produced STALE. Named errno
conversion corrected both. The [writeback suite](methodology.md#error-conversion-and-overlapping-writes)
also checked the retained file description during a second UNSTABLE
write and failure of a stable WRITE on an older pending sync error.
Reproduce with `cargo test --locked -p glidenfs --features krb5i,fixture --lib volume::writeback::tests -- --test-threads=1`.
These local results do not establish a direct STALE response over NFS.

## Returning to service after ext4 writeback loss

Focused [writeback pair](linux/README.md#delayed-writeback) on the
5a299eb server with verifier executable
`fbc281d3adca72dd74a811b97ceffd3b61aac534b4b97ab508cfe2d8e9d95e7c`.
GlideNFS `098fe1c8e8403f19` passed. Linux `975e41e908ad789d` failed.
All four original Linux COMMITs and retries retained the old verifier
after observed loss. GlideNFS reported IO, including on the subsequent
stable WRITE. The neighboring export remained usable.

In the candidate CLOSE guest, after a process restart and ext4 remount,
the first successful COMMIT and its retry carried a new verifier before
any resend. Server scope, major ID, filehandle, client snapshot and inode
matched. The new session read the original 8192 zeros, including the lost
4 KiB overwrite and adjacent block. Six direct file and device checks
agreed. The [reader](duvet/commit_writeback.py) rejected all 55 controls
and reproduced report
`678c508e9773826a1170507fb5f39a7d5623267309524b00a66b7c766a6e5254`.
The remount extension ran only on GlideNFS. Linux recovery, verifier
rotation without restart, and GlideFS loss remain open. This focused
recording does not update the combined results below.

## Saved handle after last-link removal

Focused [paired trial](methodology.md#saved-handle-after-last-link-removal)
`fc91f096b284ee7e` used the server from the 5a299eb recording and verifier
`cafbd6e9df56ec45d56c898678fd0932f11eebf8fb36e065477d33c8418e3fba`.
GlideNFS reported fh_expire_type 2 and Linux reported 0. Both returned
the original verifier and filehandle through GETFH after REMOVE. Both
returned STALE on the next PUTFH and NOENT on LOOKUP. The independent
reader rejected all 13 altered inputs and the evidence check re-read
both captures. No direct COMMIT error was observed. The prior combined
recording predates this test.

## COMMIT recording at 5a299eb

**Collected with two failed Linux comparisons. Pilot open.** Private run
`evidence-a29jlwsb` used Linux 6.12.74+deb13+1-amd64 and storage trial
`d8a3750a16f2f86c`. Use the [build prerequisites](duvet/README.md#recording-a-build)
and [storage setup](linux/persistent.md#commit-range-recovery), including
the same conditional DELETE adapter. After preparing the Duvet cache,
run from a clean checkout with the pinned tools on PATH.

```sh
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true TMPDIR=/dev/shm
GLIDENFS_RANGE_CUTS=1 nice -n 15 ionice -c 2 -n 7 python3 -u -B verify/duvet/audit.py --offline --record
python3 -B verify/duvet/audit.py --offline
```

| Identity | SHA-256 |
| --- | --- |
| Source | `46cdf5dcdb9e498c36913e6dd310cb5a21984552dee80d62250ab31fb67ae0eb` |
| Server | `93168d0ddeff8362e38d7ec2846c45fbdf2058d4f84a60f05c82a7a1e4275b41` |
| Verifier | `434ec06d00d79f091485045d1a274e0f1ae5e5474e9ba6bf26ddf7602778adea` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `50770025420d2f243fe81b470a456703e59c98431899e679e4e8de71a1d8b07d` |

The second audit reproduced the worklist byte for byte. The final
record had 299 passes, 21 ignored tests and two failures. Verus
reported 33 verified and zero errors. Stateright passed the replay,
two-restart and 174-history COMMIT batch checks. Both peers passed
114 selected pynfs cases and both mounted client profiles. The other
152 upstream cases were outside the run. The Linux client resent both
unstable blocks in both recovery scenarios.

All twelve storage trials passed, including the two [second
interruptions](#second-interruption-during-cache-recovery). After resume,
GlideNFS completed the blocked COMMIT in 10.519 ms and Linux in 21.191 ms.
The three-second deadline was unchanged. The earlier timeout is still
unexplained. This run used low best-effort I/O priority. The earlier
focused test used idle I/O priority. The observations do not isolate
the cause. Cache disk and object storage survived both interruptions.

* Linux returned success with the original verifier after observed loss
  on all four delayed-writeback calls. GlideNFS returned IO throughout.
* The [tagged SEQUENCE failures](#commit-serial-after-a-size-error)
  reproduced, including rejection of the corrected serial without a replay.
  The candidate accepted serial 2 in all four short sessions.

Other differences remain recorded separately, including RENAME, callback
flags and reply stopping points. The two failure counts do not exhaust
the open discrepancies.

| COMMIT inventory | Evidence on this build |
| --- | --- |
| Server behaviors | 38 of 39 have at least one observation. Rotation after non-restart loss remains unobserved. |
| Permitted errors | 11 of 19 directly at COMMIT, including [uncached retry](#uncached-commit-after-reconnect). REQ_TOO_BIG and TOO_MANY_OPS stopped at SEQUENCE. |
| Other conditions | DEADSESSION requires persistent sessions, absent here. DELAY, FHEXPIRED, MOVED, SERVERFAULT and STALE have no direct result in this profile. |
| Client duties | Seven separate dispositions. Server replies cannot prove client buffer retention. |

The reader rejected the wrong candidate binary, a missing `commit::select`
proof, a skipped dispatcher test, a truncated RPC capture and an absent
uncached report in separate controls. The original evidence rechecked.
The server behavior count includes partial observations. It is not a
conformance verdict. The broader inventory still has 1,201 unpaired
rows among 1,209 extracted requirements.

## Uncached COMMIT after reconnect

**Focused comparison passed.** Repeat the
[paired case](methodology.md#uncached-commit-after-reconnect).
Trial `ea5fcc7a57cccb50` used the [40f8d3d release server and kernel](#commit-recording-at-40f8d3d).
Both original calls returned NOFILEHANDLE. Both retries returned
RETRY_UNCACHED_REP at COMMIT, with no trailing GETFH. Both accepted
CLOSE at serial 6. The independent reader checked eleven RPCs per peer
and rejected all twelve altered inputs. The harness and report SHA-256
values were `75a3a720461908777e82b5f194d150c6d51e3b65cf2e74ab42f89561c593e520`
and `0141a7eef4f8b9e2f52f943c0f78ffe70941af0c7197d69006fe3cb37075501e`.
This is separate from the ten direct statuses in the earlier build.

## Second interruption during cache recovery

**Storage profile failed, 11 of 12 trials passed.** Repeat the isolated
[range profile](linux/persistent.md#commit-range-recovery). Trial
`c6a5fa226295292f` used the [40f8d3d release server and storage](#commit-recording-at-40f8d3d)
with verifier SHA-256
`d42aa86933193839b9cd52aa2b163e9be1d68303ac4cfce2aebf312104ac8e70`.

For both PrefixCommit trials the VM stopped a second time after the
cache filesystem mounted, before the daemon opened the WAL. The
independent reader matched filesystem identity and WAL bytes across
the two recovery boots. On both exports, the 4133 committed bytes,
file ID, size 1048576, mode 100644, UID/GID 1000 and nanosecond
modification time matched. The original cache disk and MinIO survived.
This covers one point in recovery.

GlideNFS BlockedCommit returned DELAY on all 291 post-resume polls
in 3000058930 ns. The snapshot saw one sync entry and zero exits.
The trace establishes no completion by the snapshot. The underlying
cause remains unknown. The three-second check stayed in force and the
reader rejected the aggregate as incomplete. Preserve this failure
across reruns. The 125 verifier tests at this checkpoint passed.

Separately, re-decoding the [40f8d3d budget captures](#commit-recording-at-40f8d3d)
found 3 GlideNFS and 4 Linux REP_TOO_BIG results directly at COMMIT,
and 9 and 12 REP_TOO_BIG_TO_CACHE respectively. The four Linux
rejections at READ are excluded. Each fresh control synced once.

## Empty COMMIT before retransmission

**Two focused runs passed under simulated loss.** Follow the
[three-instance recording](restart.md#three-instance-recording).
Both used the [40f8d3d server](#commit-recording-at-40f8d3d) and its
pinned bindings. After rollback and reclaim, whole-file COMMIT succeeded
with a different verifier. Before resend, READ returned the last synced
bytes through EOF. The following COMMIT and FILE_SYNC resend both
returned the new verifier. The third instance read the resent bytes.

Both reports covered 23 exchanges and rejected 18 changed inputs.
The old 22-exchange capture failed the roster check. The verifier's
115 Python tests passed. The report SHA-256 values were
`b1e35a25b52e2f5145c4326d69ec27f438163e178b79f4021192b784c8296a0d`
and `17aba937bf7767107f25e6cc8207ed1359444cdbccf72b803e11deb9c51da660`.
These are local GlideNFS observations. Linux comparison, physical
storage loss and the combined recording remain open.

## COMMIT serial after a size error

**Linux comparison failed.** In the [four fresh sessions](methodology.md#tagged-commit-over-tcp)
both peers accepted serial 2 in the control. GlideNFS accepted serial 2
in all three other cases. Linux returned SEQ_FALSE_RETRY at serial 2
after the exact-fit SEQUENCE error, whether or not we replayed serial 1.
Only serial 3 succeeded in both trials. The intervening replay is
therefore unnecessary to reproduce the difference. The Linux overflow
reply was incomplete again. No correction was attempted on that slot.
Keep the [RFC findings](#tagged-commit-over-tcp) open.

Private run `99fc34fe37aa9a65` used the same release server and kernel
as [40f8d3d](#commit-recording-at-40f8d3d). The independent reader
checked 41 exchanges per peer, including backing file hashes, and
rejected all 16 altered inputs. The evidence checker retained separate
fixture and reference outcomes. Harness and decoded report SHA-256
were `9093033b68c62fbff2ecb4f27cec4f2f5be5cd350ac005cf8587eb3b72888c43`
and `55ef8adabd6124c89c14e49e9f952dd69b17fa09a2eb1e964038ce7c839734df`.
This focused run does not replace a combined recording.

## Tagged COMMIT over TCP

**Focused comparison. Linux failed. Pilot open.** Repeat the
[paired case](methodology.md#tagged-commit-over-tcp). Private run
`2f65400209a15d06` used the release server and Linux kernel from
[40f8d3d](#commit-recording-at-40f8d3d) with a new test harness.
The harness SHA-256 was
`54418a688bba5439bf9c94e315dde14f0fd5af2a9608bceab2bc9b4714b8d3be`.
The decoded report SHA-256 was
`7942a559714ede4d09d7881a431ad1cd546a3cb2c5203ab11500050261375a66`.

| Peer | Reply grant | Tag bytes | Observation |
| --- | ---: | ---: | --- |
| GlideNFS | 512 | 468, 469 | Complete 512- and 516-byte REP_TOO_BIG replies at SEQUENCE. Both cached READs returned the original zeros. COMMIT succeeded at serial 6. |
| Linux | 512 | 468, 469 | Both rejected at RPC with GARBAGE_ARGS. Both earlier replies remained available. COMMIT succeeded at serial 6. |
| Linux | 128 | 84 | Complete REP_TOO_BIG at SEQUENCE. A previously successful replay returned SEQ_MISORDERED. The corrected serial 2 returned SEQ_FALSE_RETRY. Serial 3 succeeded. |
| Linux | 128 | 85 | The reply declared three results and ended immediately after the SEQUENCE opcode, before its status. |

[§2.10.6.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.4)
allows the SEQUENCE error itself to exceed the grant. The Linux 84-byte
case conflicts with [slot preservation](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.2).
The 85-byte case lacked a complete result. These describe the observed
RPC records. Neither establishes the kernel's internal cause. Both
backing files matched. Keep the Linux failures separate from the passing
capture process.

The first attempts stopped at RPC rejection (`caa2e191d77060b8`), the
previous replay (`970ce253c1172c6d`), corrected serial
(`f4fa27b8f13a65ab`) and incomplete reply (`a89bc1523b214f4a`). The final
reader checked 16 GlideNFS and 29 Linux exchanges. All 12 changed-input
controls were rejected. Changing the recorded verdict, diagnostics,
capture hash or kernel identity blocked attachment. The prior input
limit report reproduced byte for byte. The 114 Python tests and 98
ordinary verifier tests passed. The full profile has yet to run with
this change.

## COMMIT recording at 40f8d3d

**Collected with one failure. Pilot open.** Repeat the
[build profile](duvet/README.md#recording-a-build) with
`GLIDENFS_RANGE_CUTS=1`. Private run `evidence-wewd0w5z` used
Linux 6.12.74+deb13+1-amd64 and storage trial `92773a4d85118685`.

| Identity | SHA-256 |
| --- | --- |
| Source | `d677aba369aca2570dd99111e5a43352f4e70ae24c3dbc084a38b4c82d25a7e8` |
| Server | `93168d0ddeff8362e38d7ec2846c45fbdf2058d4f84a60f05c82a7a1e4275b41` |
| Verifier | `c1e77d7b665185f23280badac24e9719204ad1823da5c7bdb9835a362d559690` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `6fc4641c73a910dcc1895a903cb137f0f51b8fe169d71818ff99be0b89069f4a` |

The worklist attached 296 passes, 21 ignored and one failure.
Verus verified 33 functions including `session_replay::admit_request`.
Stateright completed replay, two restarts and 174 terminal COMMIT batch
histories. Both peers passed 114 selected pynfs cases, both mounted
profiles and all six persistent cuts each. The storage profile uses
the conditional-delete adapter with surviving cache and object storage.

The corrected reader attached `args.json` and `limits.json`. Both peers
accepted 16 operations and 8192 bytes. Both rejected 17 operations and
8196 bytes at SEQUENCE, preserving the previous reply and accepting the
corrected serial. All 24 final reply statuses agreed. The same
[12 stopping points differed](#paired-commit-reply-limits).
No cached duplicate added a sync. Linux again returned success with
the original verifier after [observed loss](#commit-delayed-writeback-at-706fc8b).
GlideNFS returned IO with and without CLOSE. Keep the Linux test failed.

The newer automatic filehandle check, expanded channel worklist and
tagged SEQUENCE test postdate this recording. The offline audit at
`57ce1b2` refused to attach these results to the changed source.

## COMMIT reply exception and worklist checks

The [tagged SEQUENCE check](methodology.md#a-sequence-error-larger-than-the-grant)
was absent from the earlier JUnit selection. The focused suite passed
17 dispatcher tests and 112 verifier tests. Both tagged requests returned
10066 at SEQUENCE. An isolated change to return 10067 failed the expected
status assertion. The first switch back to clean source reused that
modified executable in a shared diagnostic target. Forcing a rebuild
from the clean checkout restored 10066 and passed the test. Use separate
build outputs for deliberate changes. The full evidence recorder already
builds in a fresh target.

Re-decoding the three boundary captures from `evidence-o6nyimkk`
checked 39 controls and all 24 capture hashes. The new worklist separates
the 18 cached GlideNFS duplicates into three successes and 15 later
errors. All 84 original and 84 duplicate GETFH observations matched.
This diagnostic readback cannot close any rule on a changed build.

## Incomplete COMMIT recording at aaecdcd

Private run `evidence-o6nyimkk` stopped at the argument evidence check
before writeback, client resend and persistent recovery. The two Linux
mount policies completed on both servers. Both passed all 114 extended
pynfs cases. Verus verified 33 functions. No full result attaches.

The reader expected libtest to print the verdict on the same line as
the test name. With `--nocapture`, the argument and limit fixtures print
each peer name before the verdict. The budget fixture is silent. The
[regression tests](duvet/test_evidence.py) now exercise the observed
formats and require a single successful test with its summary.
Replaying the three readers on the retained inputs checked 24 file
hashes and 39 controls. This diagnosis leaves the original run incomplete.

## COMMIT input boundaries

**Focused checks, pilot open.** The [paired inputs](methodology.md#commit-input-boundaries)
ran against Linux 6.12.74+deb13+1-amd64 and GlideNFS release
`93168d0ddeff8362e38d7ec2846c45fbdf2058d4f84a60f05c82a7a1e4275b41`.
Both peers returned BADXDR at COMMIT for each incomplete length and
accepted the complete range followed by GETFH. Trial `04dd272b7fc9e733`
recorded 35 exchanges per peer. The reader rejected all 14 controls.

In trial `e08a36302422a300` both peers granted 16 operations and 8192
request bytes. Both accepted each exact limit. Both rejected 17 operations
and 8196 bytes at SEQUENCE. In each case the previous cached reply was
still available and the corrected request succeeded with the same sequence
number. The reader checked 19 exchanges per peer and rejected all 11
controls. No later rejection was observed. These two statuses are
SEQUENCE observations only.

Verus verified 33 functions including request admission. The two new
caller tests and the 109 Python tests passed. These focused results
cannot be attached to the earlier full recording. That build still needed a combined run.

## COMMIT recording at c997555

**Collected, pilot open.** Reproduce with the [recording instructions](duvet/README.md#recording-a-build)
and `GLIDENFS_RANGE_CUTS=1`. Private run `evidence-3f1aeqbz` used
Linux 6.12.74+deb13+1-amd64 and these identities.

| Input or result | SHA-256 |
| --- | --- |
| Source | `c666b78d37ed5c8cd407db57ca34a5d57d30126410e05755b201a5ef51e71efa` |
| Release server | `30f937783ee24e17ac877db0945925c302cc7b2748ed23957fe4fa5e5ca4d995` |
| Release verifier | `a1ecb5d977bb6dafc54852560a03f1c8394a1625798a886a9cafd2946b9e65d2` |
| Results | `8e3a3d373fa195b3c91ae1a2ddbbca53c58188d8fba03f7ab411ac505475fb53` |

The worklist attached 292 passes, 21 ignored and one failure. Verus
verified 32 functions. Stateright checked 174 terminal batch histories.
Both peers passed all six [storage cuts](linux/persistent.md#commit-range-recovery)
each. Both Linux client cache policies completed all 15 mounted steps.
The delayed writeback failure persisted. Linux returned success with
the original verifier after observed loss.

An independent review of the [reply comparison](#paired-commit-reply-limits)
confirmed 119 RPC pairs per peer. All 24 final statuses agreed. The same
12 stopping points differed. The raw trace accounted for 29 Linux and
37 GlideNFS syncs, including the warmup and 24 controls per server.
None of the 18 duplicates per peer added a sync. A repeated error with
unchanged data alone cannot distinguish replay from recomputation.
This review does not cover CURRENT_FH. The earlier decision for
26f4791 cannot transfer to this build.

## Paired COMMIT reply limits

**Focused comparison, pilot open.** Reproduce with the [paired case](methodology.md#linux-and-glidenfs-at-the-same-reply-boundaries).
An initial 256-byte Linux session failed during setup with 10067.
Increasing both grants to 512 preserved equality and admitted the OPEN.
On Linux 6.12.74+deb13+1-amd64, trial `07f4c5160b53622a` found 14
differences. Hegel shrank the status mismatch to COMMIT last with equal
256-byte grants and no READ padding. GlideNFS returned 10066. Linux
and the explicit cached-overflow requirement support 10067.

After correcting that choice, trial `84a167b02e934679` used release server
`30f937783ee24e17ac877db0945925c302cc7b2748ed23957fe4fa5e5ca4d995`.
Both peers granted the requested sizes. There were 119 exchanges per peer.
The independent reader rejected all 14 controls, including the old status.
The expanded Hegel property passed with a 2,000-case budget.
Verus rejected a private copy with the old strict inequality restored
and verified all 32 functions in the clean implementation.

| Observed ext4 syncs | Linux | GlideNFS |
|---|---|---|
| Warmup | 1 | 1 |
| 24 probes | 4 | 12 |
| 18 cached duplicates | 0 | 0 |
| 24 fresh controls | 24 | 24 |

The two status-only differences disappeared. On rows 0, 6, 12 and 18,
Linux stopped at READ and GlideNFS at COMMIT. Neither synced. On rows
3, 5, 9, 11, 15, 17, 21 and 23, Linux stopped at COMMIT. GlideNFS had
space for the verifier and the next error, synced, then failed at GETFH
or SETATTR. Section 2.10.6.4 allows earlier rejection. COMMIT preserves
the current handle, so the guidance about filehandle-changing operations
does not require the following GETFH to succeed. These execution differences
remain visible. All 182 file observations matched. No claim about persistence
or reconnect follows from this run.

## COMMIT reply admission

**Focused checks only.** The new
[boundary test](../crates/glidenfs/src/nfs/tests.rs) first failed on
addition overflow with a near-maximum synthetic payload. COMMIT itself
uses an eight-byte verifier. Subtracting only after the payload fits
passed that test and the [pending write check](methodology.md#commit-reply-limits).
Verus verified 32 functions, including `reply::limit`, `reply::error_size`
and `reply::fits`. Changing SETATTR's error size to eight in a private
copy failed its postcondition. Removing each name individually from
the Verus output failed the proof reader. The Hegel property passed with
a 2,000-case budget. These diagnostics do not establish the negotiated
reply, the sync count, or the correct status when both limits are exceeded.

## COMMIT storage and compound results at 26f4791

**Collected, pilot open.** Repeat the [build recording](duvet/README.md#recording-a-build)
with `GLIDENFS_RANGE_CUTS=1`, the persistent fixture tools and
`CARGO_BUILD_JOBS=1`. The private run `evidence-kq1gsgmi` recorded
storage trial `efea3212dd6a63ab`.

| Artifact | SHA-256 |
| --- | --- |
| Source | `44a5ca6503ea7ae46e62160e4b485be60145ae4884560b6989b144191e74b9bd` |
| Server | `6d2eb4b046f9d2ad104ef472572780eee30dcca65360675301232c94a61b4d59` |
| Verifier | `0e471a1686c82d7a6ea0d772892a0842d375c3ed2412ef51d43ea81e25cc466e` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Results | `1794e4a0cf47339f4a5d01824eaa58f1666302d68499ea1ef97d4d61fb17be0f` |

All twelve cuts passed readback on retained cache disks. Each peer
recovered the extension and gap with both counts, the interior slice,
the whole file after a blocked sync, and prefix and suffix overwrites
with their changed modification times. During the blocked sync GlideNFS
returned three DELAY results at SEQUENCE and Linux returned thirteen.
Both Linux client resend profiles passed after simulated loss.

Both peers passed 114 selected pynfs cases and 15 mounted steps with
each cache policy. Both compound profiles reproduced the [LOOKUP and
session checks](#commit-before-a-failing-lookup-and-without-sequence)
and [CLOSE and CREATE checks](#focused-commit-compound-observations).
The independent reader rejected 48 individual controls, 34 pair
omissions and four changed duplicate GETFH results.

There were 290 passes, 21 ignored tests and one failure. Linux again
returned success with the original verifier after observed writeback
loss. [The delayed writeback finding](#commit-delayed-writeback-at-706fc8b)
and earlier reference differences remain open. Verus verified 29
contracts. Stateright covered 174 terminal COMMIT batch histories.

Private-copy checks rejected a changed upstream outcome, a truncated
rollback record, an incorrect callback flag, missing pairs of results,
a different candidate and missing proofs. A missing storage profile
removed all recovery observations. The strict source audit still failed
with 1,201 unpaired rows.

**Reviewed pass for byte 1124770 only.** The independent reviewer checked
all 314 recorded artifact hashes, the production path, 84 successful
originals and 84 duplicates across two peers and two profiles. The
[review procedure at 26f4791](https://github.com/beyondoss/glidenfs/blob/26f4791ef7235c95d969441360ec47eaeb80dde1/verify/duvet/README.md#reviewing-current-filehandle-preservation)
attached the decision to this build only. The offline audit displayed
exactly one reviewed pass and rejected a stale results digest.
Review SHA-256
`43d827ac6e9d84baf24f130d9d128ee9ca7bbec7782dfaee29fdb1578348809f`.
The decision covers the current filehandle after success. It leaves
sync target selection and durability separate.

The later identity reader at `5b9b33c` reproduced the same observations
and rejected six additional controls on these captures. That diagnostic
does not transfer the recording or any review to the changed source.

## COMMIT before a failing LOOKUP and without SEQUENCE

The [paired and mixed commands](#focused-commit-compound-observations)
below used the same b9bd561 server. The previous four streams failed
both new roster checks. Fresh runs `d3e3ed659e37b665` (paired ext4)
and `38f026f22cbe58a1` (mixed) passed on both servers. An independent
reader checked the 16 exchanges using the retained XDR bindings.

* The original and duplicate returned five results. COMMIT (37, 601)
  succeeded with the previous WRITE verifier. GETFH returned the data
  handle. LOOKUP and the compound reported NOTDIR. No second GETFH
  result appeared.
* COMMIT without SEQUENCE, alone and before GETFH, returned one
  OP_NOT_IN_SESSION error and no payload in each case.

The [reader controls](methodology.md#commit-within-a-compound) rejected
the missing duplicate and incorrect statuses. The runs retained Linux
RENAME, undefined mode and EXCLUSIVE4_1 differences. These diagnostics
leave storage and build-specific evidence open.

SHA-256 digests of the test harness and verifier respectively

```text
a2b0a1efe87fe37ad577dfe909ecff1f48643f826d01beb95c044b82284324d1
101e286de68a1d7c2c6c42e3f88b6aeba660aaa4764b13175d56530e44643d64
```

## Focused COMMIT compound observations

Two independent reviewers decoded the [new cases](methodology.md#commit-within-a-compound)
on both peers in the paired ext4 run `fd516e2e81a73f60` and the mixed
Linux guest and tmpfs run `521f523c5b674450`.

* CLOSE accepted the current stateid after OPEN, GETFH and COMMIT.
  TEST_STATEID returned BAD_STATEID for the grant, its sequence-zero
  form and both special controls.
* COMMIT on a directory stopped the compound at ISDIR on both attempts.
  A second client saw unchanged parent attributes and no child at all
  three checks. The backing directory agreed. Removing COMMIT allowed
  the same CREATE suffix to succeed. These observations cover the
  checkpoints only.

The checkout-backed attempt `1caa88ecf4407b6b` timed out on the candidate
at pair 58, file timestamps (OS error 11). The tmpfs run leaves that
failure open. The mixed run also retained Linux differences on RENAME,
link count and change, undefined mode bits and EXCLUSIVE4_1.

To repeat with the [fixture prerequisites](README.md), export
`CANDIDATE` as the absolute path of the retained b9bd561 release server.
Use a private tmpfs directory for the mixed run.

```sh
cargo test --locked -p glidenfs-verify --features krb5i fixture::paired::live_ext4_operations -- --exact --ignored --nocapture --test-threads=1
cargo build --locked -p glidenfs-verify --features krb5i
verifier=$(realpath "${CARGO_TARGET_DIR:-target}/debug/glidenfs-verify")
scratch=$(mktemp -d /dev/shm/glidenfs-focus.XXXXXXXX)
mkdir "$scratch/target"
ln -s "$PWD/verify" "$scratch/verify"
(cd "$scratch" && "$verifier" conformance "$CANDIDATE")
```

Observed SHA-256 digests, in server, test harness and verifier order

```text
6d2eb4b046f9d2ad104ef472572780eee30dcca65360675301232c94a61b4d59
e15f0895f3dbed317c5981a2406470b65466e3cea1c8f83b6d581f232c3363a7
206eaa191c5723d1c5e5496c85f364373c34b9cdab47697bc30409f057aea5c5
```

The verifier unit run passed 98 tests with 26 ignored. All 89 Python
checks passed. These diagnostics reuse a prior server and cannot close
a rule for a fresh build.

## COMMIT storage timeouts at b9bd561

**Incomplete profile.** The [recording](duvet/README.md#recording-a-build)
`evidence-5ino5ye1` completed all twelve attempts in
`cb24c291a08e1e24`. The storage driver reported six passes on GlideNFS
and four on Linux. Two Linux trials failed. The command exited 1 before
the combined independent storage readback. No behavior earned closure.

* RangeCommit recorded the successful UNSTABLE4 WRITE at XID 7, followed
  by the COMMIT and GETFH call at XID 8 with no recorded reply.
  The driver reported OS error 11 with an eight-second socket timeout.
  The trace cannot show whether the server executed COMMIT.
* BlockedCommit timed out waiting for the storage guest's initial READY.
  This attempt never checked a blocked sync. Heavy host I/O pressure
  coincided with both failures. Causation is unresolved.

The recorder counted 290 passes, 21 ignored tests, 29 verified contracts
and the [Linux delayed writeback failure](#commit-delayed-writeback-at-706fc8b).
Both peers passed 114 selected upstream cases each and all 15 mounted
steps under both cache policies. Earlier reference differences remain open.

The [Linux resend reader](restart.md#linux-resend-recording) passed both
trials and rejected all 41 altered inputs. Neither reopen emitted READs.
The held request kept its highest slot at 0. The disconnected retry
changed it from 0 to 1. Both kept the XID. Separate readback rejected
truncation of the held request stream, replacement stream, guest trace
and synced image in private copies.

An independent reviewer decoded both client streams on both servers
for the conformance and live ext4 profiles. Each of the four combinations
preserved CURRENT_FH across 21 original successes and 21 duplicates.
Changing only the duplicate's GETFH failed in each combination.
The reviewer traced COMMIT's shared receiver and GETFH dispatch in
the Rust source. No review was attached to this failed build.

| Identity | SHA-256 |
| --- | --- |
| Source | `8246ae00717858f7f6b8fc1ed245fc9c3d6c72b0c6b432540ea39862feabf48a` |
| Server | `6d2eb4b046f9d2ad104ef472572780eee30dcca65360675301232c94a61b4d59` |
| Verifier | `eedc898e1d569d18759206d6b952a79ee9d8967f46b855acd5b16748ccb77c1f` |
| Private results.json | `6683c5da3fd220d1a123140260f55b1664e5999859e09f8d49dc7a8f523bcfa8` |

## Incomplete COMMIT profile at 53cc958

**No profile verdict.** The [storage-enabled recording](duvet/README.md#recording-a-build)
`evidence-agco11bt` passed the previously timed-out setup. Both peers
completed the 15 mounted steps under both cache policies. Before the
storage cuts, the [resend reader](restart.md#linux-resend-recording)
rejected four unexpected READs after the read-only reopen in hold mode.
The recorder retained 290 passing tests, 21 ignored tests, the Linux
delayed writeback failure and 29 verified contracts.

Independent decoding and the corrected reader agreed on READs of 16,
32, 64 and 16 KiB at offsets 0, 16, 48 and 112 KiB, respectively. The
filehandle and reopened state matched. Every returned byte matched and
only the last reply set EOF. The Linux trace confirmed each extent.
There were no wire READs in disconnect mode. Both trials passed the
revised offline reader, including 41 altered inputs between them. The
failed profile remains ineligible. A fresh full run is required.

| Identity | SHA-256 |
| --- | --- |
| Source | `1990e06f9a652cfc8ad63768c93a800f9146ceedadbb418d347d14122035b293` |
| Server | `6d2eb4b046f9d2ad104ef472572780eee30dcca65360675301232c94a61b4d59` |
| Verifier | `eedc898e1d569d18759206d6b952a79ee9d8967f46b855acd5b16748ccb77c1f` |
| Mount probe | `1cb14e50337a41650aac6223890d2f4e8d65ecd5e181d00d158373030759d4ba` |
| Private results.json | `0d5095765ba5f0e5ab307977489b4c28fd852d4b0bbc78df9fb16d13c9f715bc` |

## Incomplete COMMIT profile at 840e740

**No profile verdict.** The [storage-enabled recording](linux/persistent.md#commit-range-recovery)
`evidence-km9pb1_b` stopped before the access comparison. Trial
`0130585f3919a2ea` timed out waiting for the initial Linux owner snapshot.
The setup deadline includes image creation and boot. The harness exited
101 after 40.50 s. The initial guest stdout was empty. The retained
stderr contained image hashes and termination of QEMU during cleanup.
The cause remains unknown. The worklist rejected the incomplete run.

| Identity | SHA-256 |
| --- | --- |
| Source | `e0c852db9b66bc744e675c2f3e867ac34b276b986cee322b3ddacfac8592726d` |
| Server | `6d2eb4b046f9d2ad104ef472572780eee30dcca65360675301232c94a61b4d59` |
| Verifier | `eedc898e1d569d18759206d6b952a79ee9d8967f46b855acd5b16748ccb77c1f` |
| Fixture harness | `b49cedf729a88d475f30ede67cd51d3e0e58e5aa79acdb5d464f24dd5c361d91` |
| Private results.json | `5cb3a2d97749969d842f704699afeb27587f347ae10628cf76444cb6ed209482` |

Before that failure all 279 selected Rust tests passed and Verus verified
29 functions, including `commit::observe`. Two [private changes](methodology.md#commit-batch-histories)
to the counter and generation comparison each failed a postcondition.
The 174 modeled histories now check exact counter values. Separate tests
passed for the seeded wrap, the stable drain and the cross-inode fence.

To isolate the setup failure, use the recorded harness with a matching
source copy at its compiled workspace path. A different working directory
alone left the fixture scripts unavailable in `b0d6523353e7e577`.
After restoring that source path, trial `d134c58270a2e54a` passed in
13.18 s with the same executables and deadlines. This standalone run
does not complete the recording. Use the private directory as `dir`.

```sh
CANDIDATE="$dir/server" "$dir/glidenfs_verify-a06f05c0cc3f22ef" \
  fixture::paired::live_ext4_commit_access --exact --ignored --nocapture --test-threads=1
```

## COMMIT prefix and suffix at 430c93f

**All twelve storage trials passed. Pilot open.** Reproduce with the
[build profile](duvet/README.md#recording-a-build) and [storage enabled](linux/persistent.md#commit-range-recovery).
Private recording `evidence-mt66qgi1`, storage trial `ba7da61498076f59`,
used Linux 6.12.74+deb13+1-amd64 and the [recorded GlideFS setup](#commit-storage-cuts).

| Identity | SHA-256 |
| --- | --- |
| Source | `7c308ffb73065f66e856f7759754c0ca41d5c8a235946ffd218647b279983a06` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `eedc898e1d569d18759206d6b952a79ee9d8967f46b855acd5b16748ccb77c1f` |
| Fixture harness | `663e94eac07434a6f3bd062812823f4873d264881e1ea0e884ff2a5654441e54` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Private results.json | `1f627e71b9eee928fed843dbcf6758bf2c5315470b70b82bfb55b735958db250` |

The [lock race](notify.md) observed client overlap of 100.627 µs on Linux
and 30.870 µs on GlideNFS. The [previous run](#incomplete-commit-profile-at-360c71c)
remains inconclusive. Both blocked COMMIT retries passed. From storage
resumption to validation took 20.946 ms on Linux and 21.151 ms on GlideNFS.

The new trials each used two UNSTABLE4 writes, then COMMIT and GETFH.
An independent review of the four raw RPC streams confirmed the session,
handle, stateid, write contents, verifier continuity and requested ranges.
The decoder checked all 4133 required bytes of the prefix and all 8155
bytes from 1040421 through the last byte of the original file. Each
recovered data inode matched the changed post-WRITE `time_modify` exactly.

| Case | Server | Before WRITE (s) | After WRITE and on disk (s) | Validation to cut request (ns) |
| --- | --- | ---: | ---: | ---: |
| Prefix | Linux | 1797722896.884000000 | 1797722897.628000000 | 3617 |
| Prefix | GlideNFS | 1797722942.904000000 | 1797722943.240000000 | 4168 |
| Suffix | Linux | 1797722960.844000000 | 1797722961.684000000 | 9879 |
| Suffix | GlideNFS | 1797722976.972000000 | 1797722977.276000000 | 5040 |

A second review decoded the RPCs and read the four replay images with
`debugfs`, checking the raw inode timestamps, control file and untouched
regions. All 8192 written bytes survived each time, including the bytes
outside the requested range. These observations cannot distinguish a
whole-file flush from a narrower flush followed by background writeback.

The delay ends at the controller request. It excludes the time to stop
the VM. The cache disk and MinIO survived. The checks reject 37 altered
inputs and accept nine permitted outcomes outside the requested ranges.
They cannot establish persistence at the instant of the reply.

**Reference failure.** In the delayed guest ext4 writeback trial Linux
returned the original verifier on four new COMMITs and their retries
despite observed writeback loss. Even with the file still open the client
received no signal to resend. This conflicts with the verifier change
required by [§18.3.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3).
GlideNFS returned IO and kept a neighboring export working. The failed
export refused a subsequent stable WRITE. Recovery and verifier rotation
upon return to service remain unobserved. The failure stays in the results.

The profile recorded 286 passes, 21 ignored and one failure. Verus
verified 28 functions. Both peers passed the 114 selected upstream cases.
The mounted clients passed the application checks on both cache profiles.
Their calls do not establish which COMMIT requests the kernel sent.
The audit reproduced the ranges, individual tests and contracts. It
rejected missing proofs, stale source, altered results, omitted exchanges
and a different executable. Removing the optional profile withdrew all
range observations. Strict mode exited 1 with 1201 unpaired rows.

## Incomplete COMMIT profile at 360c71c

**No recovery verdict.** The [build profile](duvet/README.md#recording-a-build)
with storage enabled stopped at `conformance`. Private recording
`evidence-storv9vw`, comparison `28e6f98bdaec1316`, reported 0 ns of
client overlap on GlideNFS in the [lock retirement race](notify.md).
The waiter acquired the lock on poll. That ordering does not test a
race. The 274 ordinary tests and 28 Verus verifications cannot supply
the missing storage results. The worklist rejected the incomplete run.

| Identity | SHA-256 |
| --- | --- |
| Source | `090d36af046c90bd65fed57284df674a0b9a7b40f88429565b936e2114569882` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `a3d31e5dca32595ae5f8623c5c02902e6cfea1e63b42210d5bc5f42557a41fee` |
| Private results.json | `7df190a19ab0f5e3ee6c51008c0f20d63e3d10b5a2d7b8bc015446a6df2b3813` |

A diagnostic invocation in an empty directory failed during Linux
setup (`a3fbedaf7b587d0d`). Repeat from a tmpfs copy of the matching
checkout with its fixture scripts and recorded mount probe in
`target/release`. Run `"$dir/verifier" conformance "$dir/server"` with
`dir` set to the absolute recording directory. With those inputs
`c747e337f5e12d7b` measured 120.084 µs of overlap on Linux and 68.924 µs
on GlideNFS. The existing Linux reference discrepancies remain. This
standalone diagnostic cannot replace any part of the failed profile.

## COMMIT worklist at c4a650b

**Recorded and rechecked. Pilot open.** Follow the [build instructions](duvet/README.md#recording-a-build)
with [eight recovery trials](linux/persistent.md#commit-range-recovery)
enabled. Recording `evidence-h9kfqfbz` and storage trial `5816c176addfd003`
used the same kernel, server and GlideFS executable as the preceding
[writeback recording](#commit-delayed-writeback-at-706fc8b). The verifier
and harness changed.

| Identity | SHA-256 |
| --- | --- |
| Source | `660e8c43cfadf3ecf9cb501bc83eac5de3530fc1e453e9700a2c2f1eed48cb55` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `d6e64ee41321bd571b20e62651d3f92ed821d970c083a179aa4a7aec2c80ef6f` |
| Fixture harness | `a0c95a8e2348dcfc69429658bdbdaa646f63fde8a97ed5914c0c7a094f4973fd` |
| Private results.json | `43369ef633507169d924467dd01b8db7a16f15f0a9ab359e3dbeef27cb2f87d4` |

The [worklist](duvet/README.md#commit-worklist) shows 17 server behaviors,
six client dispositions and 19 error conditions. The decoder rejected
both earlier writer histories without the new case. An independent
review of the final raw calls and replies confirmed exactly one first-position
COMMIT per peer in each profile. COMMIT (37, 601) followed by GETFH
returned only OP_NOT_IN_SESSION (10071) at COMMIT, as required by
[§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3).
The connection already carried session traffic. No slot was consumed by
the fixture for this call.

The 80 original and retry pairs per peer are separate from those calls.
GlideNFS and Linux respectively returned 47 and 52 successes, seven and
two ACCESS errors, and the same remaining errors. The [permission policy](protocol.md#commit-permissions)
still needs verification. The clean-file observation refers only to the
decoded windows. It does not establish the absence of every dirty byte.
The client recovery summary is abbreviated. A single buffer also calls
for FILE_SYNC4 under [§18.3.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.4).

Both peers passed all four storage cuts. The decoded directory attributes
included size, mode, UID and GID. Only size changed. After storage resumed,
the blocked COMMIT retry took 918.809 ms to validate on GlideNFS and
12.548 ms on Linux. Both met the three-second deadline. One sample under
host load cannot explain that difference or clear the earlier timeout.

Rust and live tests recorded 283 passes, 21 ignored and one failure.
Linux again returned the original verifier after observed writeback loss.
Verus verified 28 functions. Both peers passed the 114 selected upstream
cases. All 53 verifier unit tests passed. Controls on private copies
rejected stale source, altered or missing results, missing proofs, missing
captures, a different executable and missing per-peer outcomes even after
updating the recorded hashes. Omitting the storage profile removed the
recovery observations while leaving the wire observations. Strict mode
still exits 1 with 1,201 unpaired source rows.

### Incomplete standalone timestamp probes

On the checkout filesystem, standalone comparison `ffe7d5f8b9b83ab4`
ended at XID 58 during symlink SETATTR before the new COMMIT case.
The request was recorded without a complete reply. The stored mtime
matched the request. A subsequent tmpfs run `58d420c504e257b6` reached
the new case on both peers without changing the five-second deadline.

Host syscall tracing was unavailable. In a private diagnostic build,
time the client send and receive in `Channel::send` and the filesystem
sync in `setattrs` with monotonic clocks. Repeat the standalone
[conformance command](README.md) from the checkout. Run `11f85232d8aeae26`
measured 3.630 s in syncfs during a 3.634 s receive at XID 58. The call
succeeded. A later write-only exclusive creation timed out at XID 222.
These observations cannot establish the cause of either timeout. Keep
both failures separate from the recorded build and leave them open.

## COMMIT delayed writeback at 706fc8b

**Profile collected. Linux comparison failed. Pilot open.** Repeat the
[build profile](duvet/README.md#recording-a-build) with the eight storage
cuts enabled. Private recording `evidence-qxo4crj4` and storage trial
`a5dc9a3d8ac9e68c` used Linux 6.12.74+deb13+1-amd64.

| Identity | SHA-256 |
| --- | --- |
| Source | `47c45f4c333c6eee39fd98d14cd5c396c0d9eed323506a1b0ace70513c9d368d` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `d0cfce6f634bdf80a73c13d4921a463938b457b06b6bc13ec67b7443352c1d49` |
| Fixture harness | `1d790ce070199db02e626c7859959d134bf60d13232edd6cbc30f4d0fea06770` |
| Guest kernel | `7cea037020729ded30667b7002bdadd24ced6e4f93456f62ad2a3922d56b7cc3` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Private results.json | `e3e2546385421cfe8e7ba9a7bada78368d0d59cdc961ef0a6c77e6878478a7b7` |

Four [disposable guests](linux/README.md#delayed-writeback) observed
writeback EIO. The file and raw device retained the original 8192 zero
bytes at all four checks per guest. With and without CLOSE, GlideNFS
returned IO on both fresh COMMITs, both retries and the stable WRITE at
4096. Its other export committed and read back the expected 4096 bytes
in the same server process. Linux nfsd returned success with the original
verifier on every COMMIT despite the observed loss. That would give a
client no indication to resend under [§18.3.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3).
Keep the Linux test FAILED. This experiment covers two ext4 cases per
server. It cannot establish how a failed GlideFS device recovers.

The [independent readers](methodology.md#delayed-writeback-evidence)
reproduced both verdicts. Before the fixes, reusing a Linux guest log
and changing an OPEN state ID escaped the reader. The new controls
reject both, including a guest log from the other CLOSE case. The
writeback reader runs 38 controls. A separate review matched the four
guest logs and both test outputs to the decoded observations.

Rust and live tests recorded 283 passes, 21 ignored and one failure.
Verus verified 28 functions. Both peers passed the 114 selected upstream
cases and four storage cuts each. The audit rejected altered writeback
verdicts, missing proofs, missing captures and a different executable.
Strict mode still exits 1 with 1,201 unpaired rows. The prior retry
timeout, SEQUENCE flag differences and permissions questions remain open.

## COMMIT operation grants at 2684599

**Profile collected. Pilot open.** Run the [build profile](duvet/README.md#recording-a-build)
with [all eight storage trials](linux/persistent.md#commit-range-recovery).
Recording `evidence-hdyx0q4w` and trial `278ec11212f26f8e` are independent
of the [preceding run](#commit-range-recovery-and-reply-limits-at-bbc3e02).
The Rust server, verifier and GlideFS binary hashes match that run.

| Identity | SHA-256 |
| --- | --- |
| Source | `7497f8aba5b4db5f1507c942a0e7ddbde0db5d3841a81c3a00e0916d817fd964` |
| Private results.json | `d680db579272f39bd3f786bbc44868bcbdcb5ebca327c5fd5738c8a6292f2267` |

Both peers passed four storage trials each. After storage resumed,
GlideNFS returned two DELAYs and validated in 22.77 ms. Linux returned
three and validated in 32.20 ms. Each trace showed one complete sync.
The earlier deadline failure remains unexplained.

The saved-handle decoder rejected both undersized grants among 35
individual changes. It rejected all 34 pair omissions. Rechecking
detected missing proofs, missing capture files, the wrong executable
and a changed callback flag even with matching summary digests.
The restart reader checked 22 exchanges across three instances.
The range reader passed 22 negative and three positive controls.

The roster finished with 282 passes and 23 ignored, including 20
Hegel passes and one ignored cross-user property. Verus verified 28
functions. Both peers passed 114 selected upstream cases, leaving 152
unselected. The strict source audit exited 1 with 1,201 unpaired rows.
The [next check](protocol.md)
concerns delayed writeback and neighboring exports.

## COMMIT range recovery and reply limits at bbc3e02

**Profile collected. Pilot open.** Use the [build profile](duvet/README.md#recording-a-build)
with [eight storage trials](linux/persistent.md#commit-range-recovery).
Recording `evidence-glqjlkiv` contains trial `b477665f8a332b62`.
The following digests identify that private run.

| Identity | SHA-256 |
| --- | --- |
| Source | `75178730d2b269c3f3f13d21656992cee0bd372c650d5ac51603c7824c83ed85` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `d0cfce6f634bdf80a73c13d4921a463938b457b06b6bc13ec67b7443352c1d49` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Private results.json | `c2daeff6fe422fd2df1de23ffba78eb9a4b824061814a76f4257261a3b7dced5` |

The test roster finished with 282 passes and 23 ignored. This includes
20 Hegel passes at the default budget and one ignored cross-user retry
property. Both reply limit tests passed. Verus verified 28 functions.
Linux and GlideNFS each passed the selected 114 of 266 upstream cases.
The independent readers reproduced the wire, restart and range reports.
Controls rejected missing proofs, non-passing COMMIT results, missing
captures, a different binary and a changed callback flag even after
updating both summary and file digests.

Both peers recovered all four cases with their cache disks retained.
For the paused whole-file sync, Linux returned seven post-resume DELAYs
and validated in 80.72 ms. GlideNFS returned 137 and validated in
1,511.39 ms. Each trace had one matching entry and successful exit.
The timing includes polling. These single observations cannot support
a performance comparison or explain the [prior failure](#commit-storage-at-7b7fec7).

A separate readback of the release and ext4 operation captures found
16 granted operations for all eight sessions. The writer needed eight,
the observer four. This revision's independent decoder accepted an
undersized grant. The Rust writer checked its own grant. The provisional
reader rejected all eight undersized grants and accepted the exact
minimums. This extra check was outside the recorded profile.

The [callback flag difference](protocol.md#callback-flags-on-commit-retries),
delayed writeback observations and end-to-end verification remain open.
The strict source check still reports 1,201 unpaired rows, 57 unmatched
keywords and five repeated spans.

## COMMIT reply preflight at bbc3e02

Run the [writeback check](methodology.md#commit-reply-limits) directly.

```sh
cargo test --locked -p glidenfs --features krb5i,fixture --lib volume::writeback::tests::short_commit_reply_keeps_the_pending_witness -- --exact
```

Require `1 passed` in the test summary. An empty filter match can exit
successfully. All six short and exact-fit pairs passed. Removing only the initial
`budget.check(x, 8)` from `Files::commit` in a disposable copy left
the target empty where the test required `Waiting(0)`. Checking the
final encoded reply alone can miss this regression. The COMMIT evidence
gate requires both this test and the Hegel property.

## Saved filehandles at b72302a

The [twelve cases](methodology.md#commit-with-a-saved-filehandle)
ran through the paired live ext4 operations test (`f27f7af779c47747`)
and standalone conformance command (`9f3f7212d2db599f`). Each peer
returned eight successes and four ISDIR errors, each with matching
retries. Independent pynfs decoding rejected all seven new changes
and each of the 34 original/retry pair omissions. The [callback flag
difference](protocol.md#callback-flags-on-commit-retries) remains.

These focused runs used the debug verifier and the previous release
server. A separate standalone attempt (`08077a6fc333a322`) failed at
pair 58 reading candidate file timestamps with OS error 11, before the
new cases. Keep it incomplete. A successful rerun does not explain it.
Use the complete build profile for evidence.

## Hegel reply limits at abe29ce

The [focused property](methodology.md#commit-reply-limits) passed a
2,000-case run. The debug log recorded 2,000 COMMIT errors for each
limit. On the fitting side, each cache mode reached 659 GETFH errors,
659 SETATTR errors and 682 final COMMIT successes. Each draw included
a retry of each original request. Sampling can repeat inputs.

In a disposable copy, make `budget.rs::error_size` reserve eight
bytes for SETATTR in place of twelve. Hegel found a reply over the
limit and reduced the example to a 256-byte cache, 336-byte response,
no READ padding and a SETATTR suffix. Restore the production function
before collecting evidence. The attachment test separately rejected
missing, ignored, timed-out and failed results for the named property.

## COMMIT retry deadline controls at b5ec4ba

The old verifier accepted a reply validated exactly at three seconds.
The new clock test rejects that result and anything later. Both evidence
readers require matching poll counts and enough time for each 10 ms sleep.
The storage setup change at 48b52e6 passed five offline controls, including
a modeled 22-second first-boot PUT and rejection at 31 seconds.

In a private verifier copy, select only BlockedCommit from the four
range cases. For the negative control replace the call to
`resume_storage` in that copy of `verify/linux/recovery.sh` with
`echo RESUMED`, leaving the disposable cache guest paused. Run the
[isolated recovery command](linux/persistent.md#commit-range-recovery).
Restore the script and repeat on fresh volumes. Never attach these
reduced runs to the worklist.

| Storage behavior | Linux nfsd | GlideNFS |
| --- | --- | --- |
| Left paused, DELAY replies after signal | 278 | 290 |
| Resumed, DELAY replies before success | 5 | 2 |
| Resume observed to reply validated | 55.54 ms | 21.16 ms |

Both negative trials failed at the deadline with one sync entry and
zero exits. The wire counts matched and neither trial requested a cut.
With real resumption both passed recovery and independent readback.
The reader rejected ten changes to the blocked trial. This diagnostic
uses a debug verifier and the earlier release server. The earlier timeout
remains unexplained. Next run the full profile including both peers and
all four cuts on one fresh build.

## COMMIT storage at 7b7fec7

**Incomplete.** Reproduce with the [build profile](duvet/README.md#recording-a-build)
and [eight storage trials](linux/persistent.md#commit-range-recovery).
The worklist rejected `evidence-grdcm5sx` because the storage profile
failed. These are observations from that run, with no closure credit.

| Identity | SHA-256 |
| --- | --- |
| Source | `72cd2f46a9b0cc2411be5fcc6a86f4426f923f561d458e55610d98e1942855cc` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `aa0b323e28dda0c36b2e4c8b6c5ae2958e6c3cb6ed576b1f3e4cfd598550754a` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Private results.json | `ee2e03964fb920d22c07c8e0e4f1a7dd11968b4fdb2a8f97562b67e498f0ae36` |

The test roster ended with 278 passes and 23 ignored. The [Hegel
property](methodology.md#overlapping-write-visibility) passed among
19 passing properties. One cross-user property remained ignored.
Verus verified 28 functions. Both peers passed 114 selected pynfs cases.
The wire and restart readers reproduced the saved reports. The latter
checked 22 exchanges and three distinct verifiers after simulated loss.
Controls rejected missing COMMIT proofs and non-passing test outcomes.

| Trial in `d0254ffd60be3ef9` | Linux nfsd | GlideNFS |
| --- | --- | --- |
| Nonzero offset, 4096 bytes to EOF | Pass | Pass |
| Nonzero offset, count zero | Setup timeout | Pass |
| Whole file, retry during sync | Pass | Retry deadline |
| Interior range across two writes | Pass | Pass |

The independent reader rechecked the six successful trials individually.
For the interior range it also rejected missing endpoints and a changed
clean guard, and accepted original, new and mixed side regions. Linux's
count-zero case stopped inside the cache guest on a 20-second curl timeout
during export setup. No NFS request was tested there.

The GlideNFS whole-file case captured the same open sync twice, once
before disconnect and again after a SEQUENCE-only DELAY. The client saw
293 additional DELAY replies after storage resumed and no success within
three seconds. Every retry matched the original request except for XID.
The driver slept 10 ms between polls. There is no observation of the sync
after resumption, no successful COMMIT and no recovery cut for this case.
A standalone run on the same binaries saw three post-resume DELAYs and
success. That does not resolve this failure. The [callback flag discrepancy](protocol.md#callback-flags-on-commit-retries)
also remains open.

## Standalone recovery at 5c0d201

The fresh build `evidence-8kyohcym` passed 268 ordinary Rust tests
before SIGTERM interrupted the collector during proof verification.
No full record was published. A standalone invocation of its release
verifier and server produced trial `9f47265c69064de9`. Seven of eight
storage trials passed. The candidate RangeCommit trial exited 124
during offline extraction, leaving 1,005,568 of 1,052,709 bytes.

An additional read-only debugfs pass on the eight recovered images
matched the decoded WRITE payloads, the required COMMIT ranges, directory
entries, sizes, control file and observed inode syncs. The incomplete
extraction matched a prefix of that independent read. This diagnostic
does not turn the timed-out trial into a pass. The new file extraction
limit matches the 30 seconds already allowed for offline e2fsck.

## Overlapping WRITE and storage setup at f62f95d and 73725a7

The [two-writer property](methodology.md#overlapping-write-visibility)
passed with a 2,000-case budget. In a disposable copy, shifting only
writes at offset 4096 forward by one byte caused the other client's
READ to fail. Hegel reduced the failing prefix to three bytes at 4095
and a one-byte overwrite at 4096. The zero-length operation in the
generated input was never reached. The ordinary evidence profile
uses 200 cases per property.

Two fresh build recordings stayed incomplete.

* At `f62f95d`, `evidence-yr8rpv7q` stopped at conformance. The
  candidate's lock-retirement test measured zero client overlap.
  The response checks alone could not establish a race.
* At `73725a7`, `evidence-0dmql2iv` observed 133.402 µs of overlap
  on Linux and 23.376 µs on GlideNFS. Both passed 114 selected upstream
  cases. The [storage profile](linux/persistent.md#commit-range-recovery)
  failed. One MinIO bucket PUT timed out and its retry got HTTP 409.
  Three other trials failed with curl timeout and three more missed the
  outer 40-second storage preparation deadline. None reached ARMED.
  Only candidate InteriorCommit completed. Independent readback of
  that single trial confirmed the committed slice and accepted all
  three permitted side-region patterns. No paired result follows.

The preparation change removes the repeated PUT, checks curl exit
status before comparing the response, and gives setup its own deadline.
Offline curl controls rejected a 409, a 204 and timeouts with apparently
correct output at each adapter step. Separately, disposable failures
after pausing the storage VM exercised controller shutdown, EOF and
controller death. No stopped cache VM or listener for those trials was
found afterward. One additional abort trial timed out before setup.

## COMMIT reconnect at 1f383db

**Pilot open.** [Reproduce the build](duvet/README.md#recording-a-build)
with [range recovery](linux/persistent.md#commit-range-recovery) enabled.
The [reconnect method](methodology.md#commit-after-disconnect) describes
the two clients and the boundary between driver and captured evidence.

| Identity | SHA-256 |
| --- | --- |
| Source | `916a36b3275ec759d4b86604b648167057e304dd2463591fe1101a48630050dd` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `f9780d2b77ea33fc10dad52f0f642dc7dcea7215b5dac24ac2c33f86c583174a` |
| Private `evidence-jbwtvjtu/results.json` | `7a83f9dce027a428726fea0330677b7387858f2360a00694dcc93784ed67e0e2` |

The release and paired ext4 profiles each recorded one reconnect on
each peer. In all four, another client saw the renamed file before the
retry. The retry returned the WRITE verifier, preserved the filehandle
and matched the observed directory change. The separate 224 COMMIT
exchanges include same-connection duplicates. All 26 wire mutations,
22 pair omissions and nine range recovery controls were rejected.
The reader also rejected a changed reconnect flag even when the local
summary and file digests were updated to agree with the incorrect value.

Both Linux reconnect results had SEQUENCE flags 0. Both GlideNFS
reconnect results had 1. The driver discarded the initial reply, so
these are single observations. The 56 Linux same-connection duplicates
showed 1→0. A separate inspection of the retained successful
EXCHANGE_ID and CREATE_SESSION replies found SP4_NONE and a single
session with no backchannel for each COMMIT client. No recorded
BIND_CONN_TO_SESSION was found. The [flag difference](protocol.md#callback-flags-on-commit-retries)
remains open. The retained streams cannot exclude unrecorded connections.

The release profile recorded 276 passes, 23 ignored, 28 Verus functions
and 174 terminal COMMIT histories. Both peers passed 114 selected
upstream cases. Another 152 cases remain outside that profile.
All four ordinary storage cuts passed in `37b49d785111246c`.
They end at EOF with the cache disk retained. The separate access
policy difference remains visible. The strict source audit still
failed with 1,201 unpaired rows and 57 unmatched keyword occurrences.

### Exploratory reconnect with storage tracing

A private verifier variant (SHA-256
`9ba0613ab4ccb6aa264717e7c29a51990053f29b241ee611179d3fe25edaeef7`)
used the same server and GlideFS as the release run. The first trial
stopped before boot because the temporary filesystem did not fully
allocate the cache disk. Trial `c51856ffb6603d48` used disk storage.
It combined the two extension ranges with the RENAME marker. It
restored the marker and read back the data before the storage cut.
All four recovered images matched. Each data inode had exactly one
successful ext4 sync entry and exit in its intact trace. This says
nothing about the number of physical device writes. The timing
differs from the ordinary cuts. This exploratory verifier is outside
the published profile and grants no coverage. Reproduce the approach
in the standard driver before relying on it.

## WRITE stability at 51a8155

**COMMIT open.** [Record the profile](duvet/README.md#recording-a-build)
with `GLIDENFS_RANGE_CUTS=1`. Confirm both decoders reproduce their JSON
and the worklist shows the identified build. This revision predates the
change that makes failed readback stop the recording command.

| Identity | SHA-256 |
| --- | --- |
| Source | `92e4dfb470e474c31e54af987f61518b18c5e3446af6e7b4f6246ce58838bec4` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `af860017ba1d9ba625fb014f33875609e19fc4bfbae513ed61833896b84e1e95` |
| Private `evidence-8wwn2fv2/results.json` | `bef79c296fdb6f8da200281c87c5c942487bce98023e4f3c2b7f08294c213b31` |

Both paired profiles agreed for zero and one byte. For requests in
order UNSTABLE, DATA_SYNC and FILE_SYNC, Linux returned levels 0, 1, 2.
GlideNFS returned 0, 2, 2. [Table 20](protocol.md#write-inputs-to-commit)
allows both. The six valid and three invalid combinations passed the
finite check. An independent source review confirmed the mapping.
Requiring a one-byte write to make progress is a fixture condition.
Short writes and recovery for each level remain open.

276 passes, 23 ignored, 28 Verus functions verified, 174 terminal histories
checked, 114 selected upstream passes per peer. The reader reproduced
224 COMMIT exchanges. It rejected 20 wire mutations and 22 pair omissions.
All four range cuts passed in `333cf88e9bb87d3a`. Both COMMIT proofs were
required. Failed, timed out and ignored batch and WRITE checks lost credit.
Strict audit failed with 1,201 unpaired source rows. The callback flag
and owner policy differences remain visible.

## COMMIT batch selection at 2525743

**Pilot open.** [Reproduce with the range option](duvet/README.md#recording-a-build).
This run precedes the Table 20 wire cases.

| Identity | SHA-256 |
| --- | --- |
| Source | `df950b58f46c2931514a43e063258ab431edd10f276296a63d1d2439d80365dc` |
| Server | `3e912bb4a1f94b0eb24f0d024265ca98a347ade3aaad1507d842c7a3730f5468` |
| Verifier | `c0fe6c2e6751b8f9c62f1330da8f1fe4d3d77f1989b8432acd51f5c4d3dde77b` |
| Private `evidence-clspsri1/results.json` | `dfd84f31b56a28fd46dbafaf6c6c640b254a2b8ad65f6fa5d074bea3a0e961a4` |

274 passes, 23 ignored, 28 Verus functions verified, 174 terminal
COMMIT histories checked, 114 selected upstream passes per peer and
four storage cuts passed in `cf53a832d5801013`. The wire reader reproduced
224 COMMIT exchanges. The same owner and callback differences remain.
Strict audit failed with 1,201 unpaired source rows.

[Batch selection](methodology.md#commit-batch-histories) now runs through
the proved Rust function. In a private copy, reversing the waiting
counter comparison failed both its Verus postcondition and the Stateright
history check. The evidence reader rejected a missing proof of selection
or storage errors, and skipped, timed out or failed batch tests. These
checks do not prove lock scheduling or storage behavior.

## COMMIT range recovery and WRITE at bdbfa9d

**Pilot open.** [Record the profile](duvet/README.md#recording-a-build)
with `GLIDENFS_RANGE_CUTS=1` and the [local storage prerequisites](linux/persistent.md#commit-range-recovery).

| Identity | SHA-256 |
| --- | --- |
| Source | `e8b9c8644399d8873cdaef94b8adb5d87e8d02b32738b2e84fc6abb9ad4dbf61` |
| Server | `b576c9f9b50a3c4d4adbeae1ac0eae5a6cccf2d9d34085b39bc63b8a9729d4ed` |
| Verifier | `c0fe6c2e6751b8f9c62f1330da8f1fe4d3d77f1989b8432acd51f5c4d3dde77b` |
| Mount probe | `1cb14e50337a41650aac6223890d2f4e8d65ecd5e181d00d158373030759d4ba` |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| Private `evidence-li6esnzo/results.json` | `a471eaf6302a8394123d38763ec8f9f14901bdd018bfc9c8bda7db38da5e81fb` |

273 passes, 23 ignored, 25 Verus functions verified and 174 terminal
COMMIT histories checked. Both peers passed the 114 selected upstream
cases. The other 152 were outside this run. Invalid WRITE stability
values 3 and 0xffffffff now return BADXDR on both peers. The first
exploratory attempt stopped at file timestamps with OS error 11.
A repeat before the fix showed INVAL on GlideNFS and BADXDR on Linux.

In trial `2241def0ddf1432a`, each peer committed a 4096-byte extension
at offset 1048613 with counts 4096 and zero in separate storage VMs.
After each cut the reader checked the recovered data, zero gap, sizes,
modes, owner, group and separate directory entries. All four passed.
Both ranges ended at EOF. The cache disk survived and the local MinIO
adapter emulated conditional delete. This leaves cache loss and an
interior range open.

Independent decoding reproduced both JSON reports byte for byte.
All 17 wire mutations, 22 pair omissions and nine recovery controls
were rejected. So were another trial's verifier, a different server
and missing guest observations, wire, proof, verifier or decode.
The 224 COMMIT exchanges included 56 Linux retries with the callback
flag cleared. The [owner override difference](protocol.md#commit-permissions)
also remains visible. The strict audit still failed on 1,201 unpaired
source rows across the inventory.

For the separate retry checks after recording this profile, run

```sh
read -r run _ < target/duvet/evidence.current
d="$PWD/target/duvet/$run"
python3 -B verify/restart.py "$d/server" --unstable
python3 -B verify/unstable.py "$d/server" --probe "$d/mount-probe"
python3 -B verify/unstable.py "$d/server" --probe "$d/mount-probe" --disconnect
```

The simulated loss changed the verifier and the FILE_SYNC retry survived
a second restart. Linux recovered both unstable blocks during fsync in
both connection modes. These separate runs grant no worklist credit.

## COMMIT access at 0112993

[Reproduce this profile](duvet/README.md#recording-a-build). This run
predates the batch model and the range recovery driver.

| Identity | SHA-256 |
| --- | --- |
| Source | `55027aa6f760d743ae697d7e86d3f42ab83d5abc83865922fe9133edb1b27a08` |
| Server | `cd2b8aac511687ac46d7e94e44cd89f1ff31c04d1bb34ac9359177b33c984dcc` |
| Verifier | `9f0daefdd38c88de5d869a14f5bad6eb1d2505ed35157a4b8d706b0062aa5bf8` |
| Private `evidence-qvmu6v01/results.json` | `efefa49e5f41b9dd6e4b7a706724e0e5d67f812b631cb0a4a692c53e729894f1` |

272 passes and 23 ignored, 25 Verus functions verified, 114 selected
upstream passes per server. The access check failed on the preceding
release. In this run the independent decode reproduced all 224 COMMIT
exchanges. Linux denied two original COMMITs and GlideNFS denied seven
in the permissions profile. Both peers denied the non-owner. Replays
retained the original reply after permissions changed. The [owner
policy difference](protocol.md#commit-permissions) remains intentional.
The evidence reader rejected missing guest observations, reader wire,
decoder results, proof and verifier, plus a different server binary.
The 15 mutations included a contradictory CLOSE status that the
original reader accepted. All 22 pair omissions failed as expected.

## COMMIT wire profile at f61f130

**Open.** [Reproduce the profile](duvet/README.md#recording-a-build).
The server below predates the permission fix.

| Identity | SHA-256 |
| --- | --- |
| Source | `ae38e5fb47002b0c9251e2652d02b8c42d0f6216710c00236057f9d799b59aac` |
| Server | `c8fb28415d0edc9d86838f9f0099df908cfda3a37871a6d6ddf666e62c824d3b` |
| Verifier | `9f0daefdd38c88de5d869a14f5bad6eb1d2505ed35157a4b8d706b0062aa5bf8` |
| Private `evidence-h3xxe3b2/results.json` | `22a189e7c04ca5c9a9cc31365678b6cf8fa68d20f50c0c726f95edcc9db4efa7` |

The profile recorded 270 passes, 23 ignored, 25 Verus functions verified
and 114 of 114 selected upstream cases passing per peer. Both Stateright
checks passed. The independent decoder reproduced the same JSON from
176 COMMIT exchanges in eight streams. All eleven mutations and 22
omissions failed as expected, including an error with a trailing verifier.
Removing each of eight inputs independently or changing the selected
server invalidated the evidence. Linux cleared the callback flag on all
44 retries. Four §18.3 rows have wire observations. Strict audit reported
1,201 unpaired rows. The broader pilot remains open.

### COMMIT permission probes

A temporary paired ext4 test used the server above. After UNSTABLE WRITE,
an external chmod to 0400 let the first GlideNFS COMMIT use the retained
descriptor. The next fresh call returned ACCESS. Linux granted both to the
owner and denied both to a non-owner. An independent pynfs read confirmed
the outcomes in both streams. Earlier attempts stopped at a wrong offset
in the exploratory reader. The successful repeat retained both captures.

After the [access change](protocol.md#commit-permissions), a debug rerun
denied both fresh COMMITs on GlideNFS, with matching retries. Linux kept
its owner override. All 15 writeback tests passed. The denied-flush
regression failed before the fix with IO in place of ACCESS. These
exploratory runs have no automatic evidence attachment.

## Hegel and the evidence runner

The Hegel merge `da69399` invalidated the earlier source attachment.
When Nextest ran four properties at once, 11 of 18 failed. The test
processes clear the same scratch export. The suite passed with one
worker, then passed with four workers and a [single shared group](duvet/nextest.toml)
for the properties binary. The one ignored cross-user retry case
remains open. The seed and 200-case default are unchanged. Reproduce
with the [evidence profile](duvet/README.md#recording-a-build).
All 39 audit and evidence tests passed, including checks for a different
engine version and a shadow library. A clean export passed `mise run check`
with 262 tests and 31 ignored. The release server and verifier matched
the [earlier COMMIT build](#commit-pilot-at-9fa1e44) byte for byte.

### Fresh evidence at `25aaaaa`

| Identity | SHA-256 |
| --- | --- |
| Source | `988efee62bfc8ffc137854ef6e7aea510c555774073187c4904fbb6c697e6892` |
| Private `evidence-auxqgpgs/results.json` | `f7b585409497499570aff93a39e3b166509725258b3f3173bcc49e924617baf6` |

The profile recorded 270 passes and 23 ignored tests, including 18
Hegel passes and one ignored case. Both peers passed the same 114 selected
pynfs cases. Verus verified 25 functions. Stateright passed replay and two
restarts. The independent COMMIT decoder reproduced the recorded JSON
byte for byte and rejected seven capture mutations. Only two §18.3
locations have paired wire observations in the worklist. Strict audit
still failed with 1,203 unpaired rows across the inventory.

In disposable copies, removing the Hegel library or engine lock invalidated
the attachment. The previous missing-artifact and wrong-server controls
also rejected the altered evidence.

### Exploratory COMMIT calls outside the profile

The same release server ran against a temporary debug verifier
(`3590d9ea67f9b27981f5ace2985f978281acc41d932e957ac724ed4556a0431d`).
One attempt stopped at file timestamps with OS error 11. The repeat
reached both peers. An independent pynfs decode confirmed these replies.
These observations grant no coverage. The separate Linux reference
failures in the conformance script remain open.

| COMMIT request | Linux nfsd | GlideNFS |
| --- | --- | --- |
| Symlink | SYMLINK | SYMLINK |
| FIFO or socket | WRONG_TYPE | WRONG_TYPE |
| 0, 4 or 8 argument bytes | BADXDR | BADXDR |
| Maximum unsigned offset and count, then GETFH | OK, same handle | OK, same handle |
| Whole file after owner sets `item` to 0400 | OK, GETFH ran | ACCESS, GETFH absent |

The first shared ACCESS expectation failed on Linux. A repeat recorded
the different outcomes. This case had no pending unstable write to
`item`. It leaves open what happens if permissions change between an
unstable WRITE and COMMIT.

## COMMIT pilot at 9fa1e44

**Open.** [Reproduce the profile](duvet/README.md#recording-a-build).
The [remaining work](protocol.md#commit-obligations) includes additional
errors, dirty metadata and range crash cuts, write stability, verifier
loss, concurrent batch coverage and automatic evidence.
The separate storage, client and fault trials below use the same
release server. They are outside the automatic attachment.

| Identity | SHA-256 |
| --- | --- |
| Source | `7fe9a3f8a56b57bab2cd3caf23696cf76b96d8d4b30c77d2ee791291b06826b9` |
| Release server | `0a4c5174a08dad0777ab406f73cf4ff04e7065295be61420fe68a7c2c220f736` |
| Release verifier | `d0d4b155df423fd068abc2be1cd2702dd1ecae9d4d175c5ebc94d6088d24ce5b` |
| Release mount probe | `1cb14e50337a41650aac6223890d2f4e8d65ecd5e181d00d158373030759d4ba` |
| Separate fault test executable | `d748cf094b9d7fe1c7e363d677427b429f32cd4e5fd9bcda6a351c8133b5c977` |

The private `evidence-jryv0slc/results.json` digest is
`288cd2bccf07f3f391e928f11c5ea261a780967793d8dcf17e0ece92476e32a6`.
The automatic profile recorded 252 passes and 22 ignored tests.
The extended upstream profile passed 114 of 114 selected cases on
each peer. It did not run the other 152. Verus reported 25 verified
and zero errors. The Stateright checks cover session replay and
recovery, with no new COMMIT batch model in this run.

The [COMMIT readback](duvet/README.md#recording-a-build) reproduced
the same JSON from eight distinct streams. It checked 96 COMMIT
request/reply pairs across four peer/profile combinations and rejected
seven deliberate capture changes. Linux cleared the callback flag
on all 24 duplicate responses. The worklist attached the two §18.3
observations and the storage-error contract. In disposable copies,
removing either peer's selected stream, a generated XDR module,
the release verifier, the proof or the decoded results invalidated the
attachment. Selecting the earlier `7654c8ae` server also failed.
A fresh strict audit retained the build evidence and reported 1,203
unpaired rows across the full inventory. The review of this checkpoint
covered the wire checks, error mapping and storage observations.
Full pilot acceptance remains outstanding.

### Linux clients and delayed writeback

Run [restart under a live lock](restart.md#loss-of-uncommitted-writes)
with the release mount probe. The wire test observed a verifier change,
retried with FILE_SYNC and checked the result after another restart.
The mounted Linux client recovered both unstable 64 KiB writes during
one fsync. This passed with the first COMMIT held across restart and
with that request and the connection discarded. Restoring the synced
bytes on the same inode models loss. The process kill alone would
have left dirty pages in the host cache.

Use the [delayed-writeback fixture](linux/README.md) with the release
server and both ignored tests. The exact harness here was built with
`cargo test --locked --features krb5i -p glidenfs-verify --bin glidenfs-verify`
and each filter followed by `-- --ignored --nocapture --test-threads=1`.
Both tests observed EIO through a separate file description and verified
the old bytes remained on disk. Decode each `client.wire` with the
pynfs bindings, comparing the WRITE handle and verifier with COMMIT.

| Test and private run | File held open | CLOSE before COMMIT |
| --- | --- | --- |
| live_delayed_writeback · b3e0a69647d3bee5 | IO, IO | IO, IO |
| linux_delayed_writeback · 5651110ace55920d | OK, OK with old verifier | OK, OK with old verifier |

Each column shows two fresh sequence IDs. Every post-SEQUENCE COMMIT
result repeated exactly. Linux cleared CB_PATH_DOWN on each replay.
GlideNFS retained it. The same-connection duplicates deliberately
exercise the replay cache. The mounted disconnect case separately
checks retry behavior of a real client.
The candidate also refused a fresh stable WRITE. Linux failed both
variants. The second variant deliberately stresses abnormal client
ordering. The first reproduces the false success without CLOSE.
Under [§18.3.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3),
the stale verifier hides potential loss from the client. Keep this
reference failure. These faults target an ext4 block in a guest,
separately from the persistent GlideFS cuts.

## COMMIT storage cuts

For the [shared-volume tests](linux/persistent.md#shared-volume-recovery),
use a private export of GlideFS `dd558d5c41f90a2dcee200fd4f741fa28abd2a20`.
Build with Rust 1.92.0 and `cargo build --locked --offline --bin glidefs`
and run `strip -o "$GLIDEFS" target/debug/glidefs` there.
Local MinIO used the single-writer conditional DELETE adapter built with
Go 1.26 from `verify/linux/conditional-delete.go`. These are adapted
storage results on disposable volumes. Both storage VM cuts used
`GLIDENFS_STORAGE_VM=1 GLIDENFS_TRACE_COMMIT=1`. The cache disk and
MinIO survived. This does not exercise physical power loss.

| Input | SHA-256 |
| --- | --- |
| GlideFS | `8d7cd6b51324bb5a2fbcd5740ee9d87f762bd41c6c441b8f6ab83b40732685af` |
| MinIO | `7c5bd8512c6e966455b1d198209358b2d191c77a83ab377c4073281065fb855f` |
| Adapter | `a3aca222acf721a6c61fb2ca38610e618e75543440fe2b192cd9a8813e719a84` |

On `9fa1e44`, each peer received 16 unstable writes to disjoint offsets
on the same 1 MiB file. Each writer requested a whole-file COMMIT.

| Trigger | Linux nfsd | GlideNFS |
| --- | --- | --- |
| All replies, `9f54f19a4dc20830` | PASS, 16 completed ext4 syncs | PASS, one completed ext4 sync |
| First reply, `bc066e367e40f193` | FAIL, 12 missing replies and unfinished sync calls | PASS, one completed ext4 sync |

The first-reply cut requests storage death on the first acknowledgment.
Another Linux reply was observed by the time the request went out.
Linux had eight sync entries, four exits and no lost trace records.
The other four calls were still outstanding when the trace stopped.
The Linux capture decoder rejected a missing reply. The same failure
occurred with the earlier paired build in `13c15c3affcb94cf`. Neither
failure establishes that Linux lost acknowledged data. Keep both failed
runs. The first-reply profile requires every writer and a complete trace.

`python3 -B verify/commit_capture.py` on each complete peer directory
reconstructed the 16 stripes and zero gaps. Both group captures gave
`b116502c1236429582ca21b22b7a1d14bc33f4c222c594befd1e3bc73187d4d0`.
The candidate first-reply capture gave
`6ea67d27dbad2d51b3f83294024705fd83a6957d7d7e0a758b4d479e9c701adc`.
Recovered data and control bytes matched the model even on the failed
Linux run. In each of the four storage directories, `sha256sum -c hashes`
passed. Using read-only `debugfs` on `replay.img`, compare `cat /d000/data`
and `cat /d000/item` to the extracted files. The data file had one link,
mode 0644, UID and GID 1000 and size 1048576. These were preexisting
attributes. Dirty size and metadata across range cuts remain open.

## COMMIT storage errors

The shared error conversion can surface NOSPC or ROFS after fsync.
[Neither is valid here](protocol.md#commit-error-review). In a private
copy, replace the `file.sync_all()` argument to `finish_sync` with
`file.sync_all().map_err(|_| io::Error::from_raw_os_error(28))`.
Repeat with 30. Run the following for each variant.

```sh
cargo test --locked --features krb5i -p glidenfs --lib \
  volume::writeback::tests::one_failed_barrier_fences_only_its_export_and_shutdown_drains_the_rest -- --exact
```

Only the failed syscall result changes. The test's independent healthy
export still syncs normally. On `1bac352` the first COMMIT returned
28 or 30. Both variants passed with the COMMIT-local mapping. These
are synthetic errors, not physical space exhaustion. The ordinary
first-barrier test covers the conversion and fence directly. The
private variants additionally checked the handler's use of the mapping.

Returning the input code on a fenced export in a disposable copy
failed the Verus contract and the evidence reader rejected the failed
proof. The original passed with 25 verified functions including
`commit::storage_error`. The audit rejected a missing inverse table
entry. All 38 audit and evidence tests passed and `mise run check`
passed 244 tests with 30 ignored.

## Build evidence

[Reproduce the evidence profile](duvet/README.md#recording-a-build) on
tree `d69939c7ed75afc55806131c64f081d7102739b2` before the results update.
The command ran on a private export. The working checkout independently
matched the source digest, release executables and revalidated record.
The source digest includes the verifier. Outputs stayed local.

| Identity | SHA-256 |
| --- | --- |
| Source | `f3d350b5b1aa85914209e27146cbc9a684a2414c67a08ea6d4aa53998db603ec` |
| Release server | `0a9e0e63ee54348f9936ff92fa6ef011d354afc518821b167b3f611fac4d59e4` |
| Release verifier | `83bb9cdfa9f15dda85f5eefa0a6f120ae5b69999d41d42eefb5fe95dcb0782b0` |
| Private `target/duvet/evidence-wxn77pla/results.json` | `193c25cd387af7e4769cd05700256146e0f1795a884f553f8b4c945995932f8b` |

The profile recorded 239 ordinary Nextest cases, one doctest, the
two-restart recovery model and seven paired ext4 checks. All 248 passed.
Another 22 cases were ignored. Replay is part of the ordinary tests.
Recovery visited 4,517 states with 2,048 terminal histories including
the original 576. Verus reported 24 verified and zero errors for the
kernel crate. Only the functions named in the report carry proof evidence.
The three scan decisions have contracts. Selection of all applicable opens
in the caller remains unproved. An independent decode rechecked all 576
OPEN cases on each server.

The release verifier also ran RPC, conformance, wire comparison,
two-volume isolation and the two-client mounted profile. Both peers
passed the 114 extended pynfs cases. The other 152 are unrun here.
Linux discrepancies in OPEN, directory operations, ownership attributes
and replay flags remain in the record. No new persistent GlideFS
qualification is claimed. Strict Duvet mode still failed on 1,191 rows.

All 33 local audit and evidence tests passed. The replay mutation
failed Verus and the reader rejected its output. Changing the server,
verifier, JUnit, proof, record, source or Duvet mapping invalidated the
attachment in disposable copies. The previous collector's successful
run became stale after adding failure capture retention.

An earlier trial recorded 114 upstream passes per peer but failed its
diagnostic check. Disabling Python bytecode caching caused the driver
to repeat an upstream syntax warning during the captured runs. Restoring
the pinned runner's normal cache behavior passed the original comparison
without changing the diagnostic rules.

## COMMIT source review

The [source inventory](protocol.md#commit-obligations) adds 14 AUTO rows.
The first test saw none and a change to the RFC 5662 verifier type
went undetected. After the fix all 36 audit and evidence tests passed,
including the same-sentence link to CLOSE. `mise run check` passed
242 tests with 30 ignored. Both release hashes below were unchanged.
`mise run verify:requirements -- --strict` rejected 1,203 of 1,209 rows
without both links. Two new pairs concern verifier encoding and FH
preservation. They have no automated behavioral verdict yet. The prior
evidence record is stale. Six required definitions still lack extracted
rows, starting with FREE_STATEID. The 57 unmatched keyword occurrences
and five repeated spans remain.

## COMMIT wire cases

Run the [release conformance and paired ext4 commands](README.md)
with the same release candidate. SHA-256 of the server was
`7654c8aed67d5215b9dea341336a066d2b2e6772c8d666054c77ca52b515b57f`
and of the release verifier
`d0d4b155df423fd068abc2be1cd2702dd1ecae9d4d175c5ebc94d6088d24ce5b`.
The ext4 run used the Cargo test harness. These are targeted results.
The older [build record](#build-evidence) does not cover these changes.

The pseudo-root unit test and release pair 615 both failed before
the fix. The previous server returned ROFS (30) after PUTROOTFH.
Linux returned ISDIR (21). [RFC 8881 §15.1.2.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.2.3)
describes the directory error and [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
omits ROFS for COMMIT. Both runs passed after changing only COMMIT.
Existing Linux RENAME, link count, mode and exclusive creation findings remain.
`mise run check` passed 242 tests including the doctest, with 30 ignored.

Repeat the [pynfs decode](#commit-capture-review) in `conformance.wire`
and `guard-observer.wire`. Select COMMIT followed by GETFH, with
(offset, count) of (37, 601), (4097, 0) or (0, 0). Each peer in
each run had 12 originals and 12 fresh-XID retries across two sessions.
Nine successes used one verifier and returned the supplied handle.
Missing FH (10020), directory (21) and pseudo-root (21) ended at the
COMMIT status. All post-SEQUENCE results repeated exactly. Linux
changed SEQUENCE flags from 1 to 0 on each replay. GlideNFS repeated
the flags. The decoded session grants had zero flags, with two distinct
client IDs for the COMMIT cases and no backchannel negotiated.
[§2.10.6.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.1)
permits recomputing these flags. [§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3)
still requires CB_PATH_DOWN while no path is available. Retain the
Linux difference and check the candidate flag on both responses.

The observer issued whole-file COMMIT on a clean control and then
COMMIT on the written file. The writer repeated the latter and read
back the changed block. This checks visible data and reply semantics.
Only storage cuts can establish what reached stable storage.

## COMMIT capture review

Rechecked the [recorded build](#build-evidence) using the pinned pynfs
`FancyNFS4Unpacker`. In each `check/{linux,repeat,candidate}/rpc.wire`,
decode the length-prefixed request and reply pairs, match transaction IDs
and inspect COMMIT arguments and successful WRITE and COMMIT results.
For this fixture, COMPOUND starts at byte 68 in a request and 24 in a
reply. Check consumption of both XDR bodies and compare the preceding
PUTFH to the last written handle.

Each trace contained 87 pairs, four UNSTABLE4 and 16 FILE_SYNC4 WRITE
successes and four whole-file COMMIT successes. All used one verifier per
trace. The four FILE_SYNC4 replies in the candidate's separate
`live_ext4_shares-capture/candidate/holder.wire` used another verifier.
Two samples cannot establish uniqueness. The checks exclude malformed
conformance traffic. They give no credit for nonzero ranges, filehandle
retention after COMMIT, failure handling or crash persistence.
See the [open obligations](protocol.md#commit-obligations).

## Automatic verification worklist

On tree `cd3e2eb409ad132cfd0eee4b883ebbc8581a9b77` before documentation,
`mise run check` and both [manual audit modes](duvet/README.md#automatic-worklist)
produced identical worklists with SHA-256
`854376285824e4650471d032481c8eb6f94e8282db81c689bc5435b5f2d6dc04`.
Strict mode failed on 1,191 unpaired rows. Of 1,195 rows, 11 share five
repeated spans. A separate count from the text headings agreed on all
68 operations. Seven required and four optional definitions yielded no
extracted rows. Their prose needs review.

All 21 audit tests passed. Removing section metadata or moving a section
to the wrong numbered heading failed the audit. In a disposable checkout
a cold cache printed setup instructions. Removing or corrupting the cached
RFC 8881 text removed the prior worklist and failed offline. Restoring the
input reproduced the worklist.

The local Rust check passed 240 tests with 30 ignored. Server and verifier
CLI hashes matched the [previous run](#operation-inventory-audit). No new
live or upstream results are claimed. Private logs and worklist in
`target/worklist-cd3e2eb409ad132cfd0eee4b883ebbc8581a9b77.tar.gz` have
archive SHA-256 `6b1dd54b5f2069a3756f69f311feb19068fa62fa7db3e99479aada0c042cfeb6`.

## Operation inventory audit

On tree `06b5b8a026f8a15e612fd98caf60aaac59bb737f` before documentation,
[the audit](duvet/README.md#operation-inventory) matched all 68 operation
rows, 65 headings including the two illegal operations, two XDR enums
and four XDR unions. Twenty rows have feature conditions. Sixteen become
required under the conditions listed and four remain optional. A second
reader checked all 68 numbers against RFC 5662 and all 63 primary definition
sections against the plain RFC 8881 headings. These checks cover the
declarations. They leave referenced type bodies and dispatch behavior open.

The previous operation comparison accepted changes to a retired opcode,
a callback result type, a feature requirement and a definition target.
All four mutations now fail. The baseline and 17 negative controls passed.
Fresh and cached reports reproduced the [source audit](#duvet-source-audit)
hash. Strict mode still failed on 1,191 rows. The static coverage CLI
preserved all 68 names and statuses. Its scenario touches parts of 17
required forechannel operations.

`mise run check` passed 240 tests with 30 ignored. The release conformance
scenario and all seven paired ext4 tests passed for GlideNFS. The server
hash was unchanged from the source audit. The independent decode of
`9fbfa29b59fa31e0` reproduced all 576 share cases per server, including
the 155 Linux differences. The other reference failures remain in the
capture logs. This run did not requalify the upstream suite or persistence.

| Artifact | SHA-256 |
| --- | --- |
| Verifier CLI | `83bb9cdfa9f15dda85f5eefa0a6f120ae5b69999d41d42eefb5fe95dcb0782b0` |
| Wire tests | `14eb7d9213f2b1fb98a9a8e24d8361f7d734b27f5d762bf36862f52f647662b1` |
| Private `target/operations-06b5b8a026f8a15e612fd98caf60aaac59bb737f.tar.gz` | `d11281aa1411b364cb3fc667114da10f297f2b78b0a4939a5e88ba30cd6aa1c8` |

## Duvet source audit

[Run locally](duvet/README.md) on source tree before documentation
`5971ed06f72d7efeff9e4a8e502cbacde6667d3a`. Duvet 0.4.3 produced
byte-identical v2 reports on a refreshed run and a separate cached run.
Report SHA-256 `bb354c95a7142098a97a33bc1c3046449b0097e3d4dd72a4868f0ece92aade6e`.

| RFC | Native rows | Added context or rules | Keyword occurrences outside native spans | Still outside |
| --- | ---: | ---: | ---: | ---: |
| 8881 | 1,126 | 13 | 33 | 23 |
| 5662 | 4 | 0 | 10 | 10 |
| 8178 | 28 | 0 | 9 | 9 |
| 8434 | 24 | 0 | 15 | 15 |

Of 1,449 uppercase keyword occurrences, the supplemental entries recover
ten missed by the native text alignment. Repeated error sentences mapped
to the wrong fields in OPEN and OPEN_DOWNGRADE. Other missed contexts
included ACLs, state protection and channel limits. The [remaining 57](duvet/README.md#where-extraction-loses-information)
are retained. All 68 named operations match the XML statuses and XDR
names after separating ILLEGAL and CB_ILLEGAL. The review inputs also
include 28 XML tables, 205 source blocks, 14 artwork blocks and 56 errata
records, including 42 on the predecessor.

Only the four explicit share checks in §9.7 have both exact source and
test links. **Strict mode and Duvet's full query failed** on the other
1,191 rows. Neither the rows nor the unmatched keywords are counts of
missing server behaviors. The inventory still needs applicability review,
separation of compound requirements and independent checks for unkeyed
semantics. The 12 audit tests passed, including 11 negative controls.

On this tree Verus verified 24 obligations with zero errors in the kernels
crate. `mise run check` passed 240 tests including the doctest and left
30 opt-in tests out. All seven paired ext4 checks passed separately.
Reference failures remain visible in READDIR, RENAME, ownership attributes
and OPEN. A separate pynfs decode of run `05a24feac83ec470` reproduced
the [share matrix below](#open-share-reservations), including both Linux
deviations. This did not rerun the full upstream suite.

| Artifact | SHA-256 |
| --- | --- |
| Server | `0a9e0e63ee54348f9936ff92fa6ef011d354afc518821b167b3f611fac4d59e4` |
| Verifier CLI | `7e0a74223a80021e5bd1e76b12697257e07db90b42d8c753e696bce6d255c6b2` |
| Wire tests | `e0d0bf5fb1f41ee517d466f7264a11b44c9f1eed11c89591ee09358386f89977` |
| Private `target/requirements-5971ed06f72d7efeff9e4a8e502cbacde6667d3a.tar.gz` | `379edb49842514443c3a552b1e6aeafd228abc320c0cf6b6dc31a1e513ffdc7a` |

## OPEN share reservations

[Reproduction and proof boundary](methodology.md) · code tree before docs
`ba41f58e06fdf295dc9e34e9938af1f86da2b5bd`,
server `3cb4ca5829d50250e2724f02547f4a0fb2184a927c4960cfa62bdf8e279efa04`,
wire tests `1a8a539cfa997e9a6637143ebb0c54ac4e9cb75f4afc11d2a6327c781e1abace`.

Independent set intersection agreed with all 256 cells derived from
RFC 8881 §9.7 and RFC 5662. No verified erratum changed this rule.
The Rust comparison covered 12,288 inputs including synthetic masks.
Verus 0.2026.11.02.8bf68ee reported 24 verified and zero errors across
the kernels crate after a clean package rebuild. `mise run check`
passed 147 server tests, two kernel integration tests, 90 verifier tests
and a doctest. The seven opt-in paired ext4 tests ran separately.

Run `3f4964976d0f08de` exercised 12 held modes × 16 requests × three
owner relationships. An independent pynfs decode checked 6,324 candidate
and 6,298 reference RPC pairs against sets of READ and WRITE rights.

| Primary requests | OK | SHARE_DENIED | INVAL | BADXDR |
| --- | ---: | ---: | ---: | ---: |
| RFC and GlideNFS | 75 | 357 | 144 | 0 |
| Linux nfsd 6.12.74 | 86 | 346 | 0 | 144 |

All 357 GlideNFS conflicts succeeded on a fresh request after CLOSE.
The 192 same-owner attempts each had 12 competing probes before CLOSE,
including after failures. Both complementary upgrades to DENY_BOTH
also exercised WRITE, replay and READ on the upgraded stateid. The
guests confirmed the seeded file hashes before and after the run.

Linux [rejects zero access during decoding](https://github.com/gregkh/linux/blob/v6.12.74/fs/nfsd/nfs4xdr.c#L1032-L1092).
It also [skips the existing deny check on some upgrades](https://github.com/gregkh/linux/blob/v6.12.74/fs/nfsd/nfs4state.c#L5661-L5688)
when the exact access mode is already held. The 11 affected requests
conflict with the holder's deny bits only. Both deviations remain
reference failures. The candidate must satisfy the RFC.

Three private negative controls distinguished the checks.

| Change | Observed failure |
| --- | --- |
| Interpret the disjunction in the extractor as AND | 98 table cells disagreed with sets. The Rust comparison failed. |
| Ignore incoming deny against held access | Verus rejected the step contract. The Rust comparison failed. Live run `3d07677a93f38529` caught OK instead of SHARE_DENIED at requester RPC 23. |
| Compare only the first byte of same-client owner names | The kernel comparison still passed. Live run `cd421b95eecfb25d` caught an upgrade instead of a fresh stateid at holder RPC 404. |

Local archive `target/share-ba41f58e06fdf295dc9e34e9938af1f86da2b5bd.tar.gz`
has SHA-256 `76c6b2f61f26e99a4017c96ee77c1e2fa53243d3aa459c61a1e9c5ebc6bb5140`.

## Two-client exclusive OPEN schedules

### Rerun with the merged replay kernel

On top of `63c5cff`, the workspace's former `--all-features` command
activated the [replay negative control](replay.md#negative-control).
Nine server tests failed. The normal check now explicitly selects
the server and verifier Kerberos features. It passed 147 server
tests, the replay model, 90 verifier tests and one doctest. All six
paired ext4 tests passed separately. Verus was not rerun here.

Tree before documentation `0b9da39f74e45891b323d2f038e1c3a202a66bc1`,
server `bff6cfbbcdd4e53bcfcaa95ac4c645743f4263a1379c4b7e7bca836dd28f6f20`,
test executable `ed3ba527a7463f73816c39daccaf09a8bb3b39863bee616a5218d89988c8a7a0`.
Run `8c4346a504345786` repeated all 60 schedules on each server.
Independent pynfs decoding confirmed the same results as below.

For a separate negative run, build with a private target directory and
`cargo build --locked --release --workspace --exclude glidenfs-verify --features glidenfs/krb5i,glidenfs-kernels/mut_replay_executes_twice`.
Point `live_ext4_orders` at that directory's release server.
Run `e4e23d77abb22922` failed at creator RPC 7 on schedule 0.
The replay duplicated the original request except for the XID.
The OPEN stateid sequence advanced from 1 to 2 and the directory
change information differed. Local capture archive SHA-256
`e6e0cb9d2a4ddc98922b518a5cf26b450d3b47c55a035d059bab430911ec3b12`.

### Initial run and permission fault

[Reproduce](README.md#run-locally) with `live_ext4_orders`.
Code tree before documentation `721e9ccb40d1be825c2ad56d04d2e30e70d18c9f`,
server `89cb5f9606b60fbe99e10df8bc838fa35e39db317661ba226a381ff0c83d4c05`,
test executable `102ab60280d90b02a3b5905892c5b7ec780ec8c1ba6bf5bddc562264607e36fe`.
`mise run check` passed 146 server tests, 90 verifier tests and a doctest
with 29 opt-in tests omitted. All six `live_ext4_` tests passed separately.
The earlier Linux reference failures in other operations still apply.

Both guests ran all [60 histories](protocol.md#two-client-exclusive-open-schedules)
in the same order (`867fb7dfcc0b821b`). The pinned pynfs decoder
independently checked the OPEN requests, replay results, permissions
and 420 stat observations on each side. Fresh OPEN results follow.

| Guest | OK | ACCESS | EXIST |
| --- | ---: | ---: | ---: |
| GlideNFS | 15 | 15 | 30 |
| Linux nfsd | 30 | 0 | 30 |

Linux applied owner override on 15 matching retries. GlideNFS replayed
seven denials after permission restoration and one success after
revocation. All changed verifiers returned EXIST. This covers ordered
requests under one UID on ext4.

In a private build, return ACCESS before the verifier comparison
when the requested mode is 0200 and the existing mode is 0600.
The scripted operations passed (`fcb84b922ac8c720`). The generated
test rejected this build (`496b29ccfcbeda04`) on zero-based schedule
20 at creator RPC 152. B revoked and restored access before A's
fresh matching READ open. Local capture archive SHA-256
`4a985be4f4cdb727332d4d7d43ab59975813636aa460ea6bdc851233b8c352f8`.

## Exclusive retries after permission changes

Server `89cb5f9606b60fbe99e10df8bc838fa35e39db317661ba226a381ff0c83d4c05`,
release CLI `1f879c91085ad91bf0f2337621fddf9d188512a5a19765832510ef0e4702e303`,
debug CLI `ec2ca64182fd478940199d69d23ce13a2a388bfd5557d996fbd0836c2f373904`,
test executable `d8e2268b585c994889cd6ab19b4d1a8cabdbf41d15c091a1984ea68bf9139820`.
`mise run check` passed 146 server tests, 89 verifier tests and a
doctest with 28 opt-in tests omitted. The five `live_ext4_` tests passed
separately using the [paired setup](README.md#run-locally).

The previous server returned ACCESS on a changed verifier
(`cb4a8c938ae9376b`) and a matching verifier (`0fb7c7bc559a8e32`)
when mode 0200 permitted the requested write. The final
[two-client test](protocol.md#permission-changes-during-exclusive-creation)
rejected the previous server at 0000 (`d7142d42b6bb47bc`). It also
rejected two deliberate regressions. Widening 0200 to 0600 failed
the second client's GETATTR (`e276beb87476b5ed`). Dropping the
saved mode bit failed the successful retry's attrset check
(`444b8a6ac100f693`).

The pinned pynfs decoder rechecked both clients on each server
(`71a5565db4dda3ed`, `93a88b4335c6650a`, paired ext4 `ac67582c41720773`).
Both peers replayed the original success across chmod, rejected
changed verifiers with EXIST at both modes, and wrote and read back
4096 bytes. Linux granted two fresh matching OPENs under owner
override where GlideNFS returned ACCESS. Each guest supplied nine
independent stat observations. Host runs inspected the candidate's
inodes directly. These tests use one effective identity. They leave
[legacy and filesystem constraints](../ARCHITECTURE.md#exclusive-creation)
open.

RPC, 87 wire pairs with 20 replays, isolation and both mount policies
passed (`e0bcce29ae14829e`). Linux reference findings for RENAME,
modes, exclusive creation, ownership and READDIR remain. The release
verifier resolved `suite route` for all 266 registered IDs.
The release CLI rechecked 150 distinct upstream results per server.
Each passed 145 across extended (`pynfs.zyEQMhue`), tree
(`pynfs.zjUu3LYs`), special (`pynfs.bN4gOq1k`), XDR
(`pynfs.fhzIMMMv`) and errors (`pynfs.eSVB4wuz`). Both failed
COMP3, RNM8 and RNM9 (`pynfs.obADsKKl`) and RNM1b and RNM1c
(`pynfs.K4dtKql0`). The remaining 116 include 18 minor-version-2
cases. See [profile commands and limitations](suite.md).

Private archive `target/perm-199e1ba730c90cf71fd56ef12a79e3ba94adfbff.tar.gz`,
SHA-256 `b942cf5ed7a74c5e05673ab4546f33da43dba73e15327f554bab050f2cd60b1e`.
It includes the decoder, negative control diffs, routes and captures.

## Exclusive creation and attribute reporting

Server `16707b296057d48f3eb2ceeb35185b9d1502e421a5e996ed602557f549068659`,
release CLI `9a800142c26e29419018b2efb01cbcdb8068f97ff275870a978442908fb5bf82`,
debug CLI `a7a65bdcd5ac9bd422535aa00c39a42641a52af5bfa9e5b4aed9d5dca1366eca`,
test executable `cffb9b729e8993a416d6e61c0e72aedd0943012f6204f0b9801ed3be08b3dade`.
`mise run check` passed 142 server tests, 89 verifier tests and a doctest,
with 28 opt-in tests omitted. All five `live_ext4_` tests passed separately
using the [paired setup](README.md#run-locally).

The [exclusive creation checks](protocol.md#exclusive-creation) failed
against the previous server at attribute 128 (`710e61d3a28b1a9c`).
The new server returned INVAL for all six forbidden masks, including
replays, and left the directory intact. Removing the saved attribute
mask failed on the mode-only retry (`18edac1e1cf4f9be`). Reapplying
size zero on retry failed the read of the written block
(`89f0e3099a87e119`). Omitting the initial resize failed the first
GETATTR (`5a8d849de6b9517e`).

Two earlier reference runs (`57c4419302b4b865`, `b182f81eb1dbf307`)
stopped on a different change value for the same Linux fileid.
The revised check reads time_metadata as well. In the paired guest
run (`8261249e869128a8`), Linux advanced both change and ctime on
the fresh size-bearing OPEN. Both stayed fixed on GlideNFS.
Linux set the requested nonzero size only on that second OPEN.
The independent guest stat sequence was 0, 37, 37, 4096, 4096 on Linux
and 37, 37, 37, 4096, 4096 on GlideNFS. Linux also created two files
with unadvertised bits and rejected two requests with BADXDR.
Retain both reference findings.

The pinned pynfs decoder independently checked each side in the guest
run and both host runs (`ffd9f561534e5eb3`, `b9b6558cb4df1ca0`).
It checked the four creation cases and six rejection cases, including
request masks, returned masks, retries, changed verifiers, handles,
size and inode identity. Guest logs supplied 22 stat observations per
Linux run and 20 for the candidate on guest ext4. Host runs checked
the candidate's inodes and bytes directly.

RPC, 87 wire pairs with 20 replays, two-volume isolation and both
Linux mount policies passed (`fcacb7942d80e1ce`). Earlier Linux findings
for RENAME, link counts, modes, READDIR and ownership remain. The release
CLI rechecked 150 distinct upstream results per server. Each passed
145 across extended (`pynfs.CWLkoZpY`), tree (`pynfs.Bp52Yjio`),
special (`pynfs.XfItBzaw`), XDR (`pynfs.asRB5Nov`) and errors
(`pynfs.ld8v2yQ5`). Both failed COMP3, RNM8 and RNM9
(`pynfs.q6HnCbHl`) and RNM1b and RNM1c (`pynfs.N8gvHgIL`).

Reproduce with [the paired commands](README.md#run-locally) and
the [upstream profiles](suite.md) above. The negative controls used
separate copies of the server sources. Their diffs, capture decoder,
raw evidence and earlier stopped reference runs are private in
`target/excl-9f62661025463e6a41d83f73c237a1d8453721a9.tar.gz`,
SHA-256 `5682aac88dd0e5a72b24669992e282946c61dff465da648c303194aaf53ec088`.

## Setting access and modification times

Server `66121e9339a6eaaa7daf46ed633c25d317275b952c11cbbe976e3a2ee08aa04c`,
release CLI `24fcc5eae44716fac2fb72a9248cfe023c36b09fa6f13836f7366c3aac9a81b2`,
debug CLI `6a044fb75e7430da87f957172e2d043f2aa4a9bbe6454f0917e38353b12c6c5f`,
test executable `74c1b3dad30851e48a2d703db9358ccd240ed2a4ac5b749f21c1361586b146c6`.
`mise run check` passed 141 server tests, 89 verifier tests and a doctest.
It omitted 28 opt-in tests. The five `live_ext4_` tests passed separately
using the [paired setup](README.md#run-locally).

The previous server returned ATTRNOTSUPP on the direct request
(`5bcb1080e8b9204f`). With that server mounted, B's set_times succeeded
but both clients saw the original times (`18d2d3182228e920`). B's
SETATTR bitmap was empty. The server did not advertise the setters.
The new [timestamp tests](protocol.md#setting-timestamps) rejected two
deliberate regressions, updating an omitted field (`66f46a82fc8d908c`)
and omitting a changed field from attrsset (`7e3a42c416f79fc3`).

On both servers the pinned pynfs decoder independently matched 24
successful timestamp updates including retries per operation run
(`db21398bdfa2222b`, `8119113c32b1ef3b`, `90bca294c2684bc5`).
The last used guest ext4 on both sides. Each client observed the exact
times on both servers under both cache policies (`b3cd48c10dc6b48f`).
All four runs passed 15 ordered steps. In a separate earlier variant
(`41c4c711443b6f12`), Linux granted B a write delegation, returned
the expected mtime to B, sent CB_GETATTR and reported a newer mtime
to A. [RFC 8881 §10.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-10.4.3)
describes delegated timestamp handling. That discrepancy remains open.
The passing test opens the file on A before B sets the times.

RPC, 87 wire pairs, 20 replays and two-volume isolation passed.
Linux reference findings remain for RENAME, link counts, modes,
ownership and READDIR. The release CLI rechecked 150 upstream results
per server. Each passed 145 across extended (`pynfs.D9eODbba`), tree
(`pynfs.tyFejqTn`), special (`pynfs.bRfRyy7u`), XDR (`pynfs.jVDb50G0`)
and errors (`pynfs.9AE06Cx9`). Both failed COMP3, RNM8 and RNM9
(`pynfs.0b8Ocdni`) and RNM1b and RNM1c (`pynfs.uGCaZfn3`).

Follow up on exclusive OPEN. The decoder showed Linux reporting
time_access and time_modify on both creates and retries. GlideNFS
stores the verifier separately and reported neither. Both reported
mode for EXCLUSIVE4_1. The scripted test currently checks the length
of this bitmap and skips its contents.

Private archive `target/time-1de8f94fe14787fb033ab118f30baf6c389034ec.tar.gz`,
SHA-256 `3ece2afd3b1335770eb60943c870ccc17bc9b4817385bc5cc50c0b8494ba6618`.

## File ownership, permissions and group inheritance

Server `302b3735681b109f4387e3657e4e68798858868cd321911c09dffd4c8f1f6954`,
release CLI `382241cecc2d894a2b472b1c92a4bfc8dbc54a56832065a59907e4b2075f6054`,
debug CLI `312048a3b642f27f587334f931b428d585226fc6002e25cea5e212473c4a8129`,
test executable `b197597e10014e716b95ee202546ad8a0656597d5ef8e0fc7fe87c071eff2360`.
`mise run check` passed 140 server tests, 89 verifier tests and one
doctest with 28 opt-in tests omitted. All five `live_ext4_` tests
passed separately using the [paired setup](README.md#run-locally).

The [ownership checks](protocol.md#file-ownership-and-sticky-directories)
ran three times (`e363755b19024ad5`, `a8bff2b868e85874`, `a2e0986671200dcb`).
The pinned pynfs decoder independently checked reader and writer captures
and guest observations for each side. All four ownership pairs matched
the inodes. The effective caller could read three files, open none for
write and remove only its own file in the sticky directory. The setgid
child directory and nested file both inherited group 37. Linux reported
success on four unauthorized assignments but stored 1000:1000 each time.
GlideNFS returned PERM, including on replay. Retain those four reference
failures. The two clients use a single effective identity.

The old server reported group 1000 instead of 37 (`832d3f45c7409b6a`).
Omitting the inode ownership check let a foreign SETATTR return success
(`cc41ec9469008947`). Unconditionally resetting directory mode lost
inherited setgid (`ec9bb2da22eef956`). The verifier rejected all three.

RPC, 87 wire pairs with 20 replays, isolation and both Linux mount
policies (`a78725c30d1d1c2b`) passed. Operation runs (`23a990823cc590e1`,
`8e0f64c462089d03`, `f840ef2df4bb91eb`) kept the Linux RENAME,
link-count and mode discrepancies. READDIR (`8c88bd077d6db603`) retained
the reference size failure. The release CLI rechecked 150 fresh upstream
results on each side. Both passed 145 across extended (`pynfs.MZhwwPG7`),
tree (`pynfs.9RzbQ8Ck`), special (`pynfs.Hla4FOa9`), XDR (`pynfs.PWTf9jdx`)
and errors (`pynfs.oRzhGHjN`). Both failed COMP3, RNM8 and RNM9
(`pynfs.nlxgrKTJ`) and RNM1b and RNM1c (`pynfs.gN24UQaz`).
Private archive `target/owner-f35b2138946b3faebbfe5568cd8a46a7f1a35025.tar.gz`,
SHA-256 `4085c8d516a75b57e40840c3f44bc6af88ccb2fdb140cd1c7099d132df23fff2`.

## Conditional updates and masked mode errors

Server `a1f594fb1b708f370412753f050f605df05c0d3c10ac93d8ccddd68c067a68bd`,
release CLI `382241cecc2d894a2b472b1c92a4bfc8dbc54a56832065a59907e4b2075f6054`,
debug CLI `1bdd0df6c402055d028239b78a0236c6c1fdd447c58cef23fe42775136130767`,
test executable `7ee60b2fe0eb0309921ab18f09a353248313b664cb75b8443273f9681799e6c2`.
`mise run check` passed 139 server tests, 89 verifier tests and one
doctest. Of 27 opt-in tests omitted there, all four `live_ext4_` tests
passed separately with the [paired setup](README.md#run-locally).

The release CLI (`530860831e29673b`), separate ext4 guests
(`d63fb2505ed67cbc`) and `mise run verify` (`ed338050ef0ad4f0`) passed
the [twelve two-client cases](protocol.md#conditional-updates-within-a-compound)
on both servers. The pinned pynfs decoder checked each original request,
retry and second client's observations. The ten failures in each set
preserved mode 0400. The two successes reached 0700. All twelve retries
left the other client's 0600 update and change value intact.

For [masked mode](protocol.md#masked-mode-errors), including retries,
GlideNFS returned INVAL 16 times and ATTRNOTSUPP twice per run. Linux
returned ATTRNOTSUPP all 18 times. Retain this discrepancy alongside
the previously observed RENAME, link-count, undefined mode bit and
READDIR size failures.

The old server failed CREATE (`3895f749e38888db`). Two builds omitting
validation of the mask (`3e86e10cb706414d`) or the value outside that
mask (`5b6a58b67c5c1287`) failed SETATTR. A third build executed the
next SETATTR after NVERIFY failed (`fa7362474e3eb3da`). The decoder
confirmed the reply ended correctly at SAME with prefix mode 0400.
The second client caught the same inode at 0700.

RPC, 87 wire pairs with 20 replay checks, isolation and both Linux
mount policies (`a70ae3b8ee77cc17`) passed.
The release verifier rechecked 150 distinct upstream cases on both
servers. Each passed 145 across extended (`pynfs.E9CZKBel`), tree
(`pynfs.86SVs8xI`), special (`pynfs.wFEDXi8t`), XDR (`pynfs.FUtdC3DD`)
and errors (`pynfs.EPbYHBfe`). Both failed COMP3, RNM8 and RNM9
(`pynfs.sjVa1v0j`) and RNM1b and RNM1c (`pynfs.Z0beMNSr`).
Private archive `target/guard-8e1c817f1a9a766832da00d48370350ad7203049.tar.gz`,
SHA-256 `50cc45cfc734ea323af2d2a35af5edea4d71810e1765128ed37d6fe479c980ca`.

## Sticky modes and undefined bits

Server `1cf9c3b957207d0cf64d78ace80acd3ef641b171366fea5af49805149b285e08`,
release CLI `89952d00675843e404e8037822483d86a9756e1694e20783da94cb1efbe1019f`,
debug CLI `d270ecd0635d32c96f95b14df5bcbc698801f6d305963d9ff44c3b71a9619ddc`,
test binary `10e142446432cc1ee7de459e14344d46b491021e15b3d2ddf7ad6d50f06fe336`.
`mise run check` passed 138 server tests, 89 verifier tests and one
doctest. It skipped 27 opt-in tests. The four live ext4 tests passed
separately using the [paired setup](README.md#run-locally) and the
`live_ext4_` filter with `--ignored --nocapture --test-threads=1`.

The [mode checks](protocol.md#mode-updates-on-pinned-inodes) caught the
previous release returning 0700 after accepting 01700 (`7d392bece9ed4bb9`).
Allowing bit 12 in the predicate parser produced NOT_SAME instead of
INVAL (`fec93842542c0050`). Allowing it in the mutation parser produced
CREATE success (`b9144a39f41ec4bb`). Each negative control failed at
the expected assertion.

The release CLI (`482ca582d00d0c16`), live ext4 pair (`aa781ff4b2874ba3`)
and `mise run verify` (`f00c25f4371ce7ef`) all passed on GlideNFS.
The pinned pynfs decoder independently checked all six captures.
READDIR returned the expected seven modes. REMOVE failed with ACCESS
at 01500 and 0500 and succeeded at 01700, including retries.
Linux accepted undefined bits 12 and 31 in all five operations where
GlideNFS returned INVAL. Keep this reference failure alongside the
RENAME, link-count and READDIR size failures. One owner was tested.
RPC, 87 wire pairs including 20 replay checks, isolation and both
Linux mount policies (`edc072a2145c595c`) passed.

The release CLI rechecked 150 paired upstream results. Both servers
passed 145 across extended (`pynfs.dukd9vnT`), tree (`pynfs.FuOmdR0I`),
special (`pynfs.QZJy3pmy`), XDR (`pynfs.r3H88VKd`) and errors
(`pynfs.QUh0Z4OD`). Both failed COMP3, RNM8 and RNM9
(`pynfs.q2B6tUIV`) and RNM1b and RNM1c (`pynfs.yogo2ZJ9`).
Private archive `target/mode-4749618a789c30c738b06be22b6476004f8483a8.tar.gz`,
SHA-256 `4770490ea4134dad2eac81059b17d18fd604b904041ec20e34e66455852021b8`.

## Device metadata and cross-directory moves

Server `851daea048ebbc196a3f6bf653f2570bac75cb93d6e350cc0568081812621781`,
CLI `7e5ad46185d171270d75ab71f71b787eb10040bde44765f927d2af449866d26c`,
test executable `12b2b38a8ea455bbedf27d1f49d42b309703d22511bdf6d831280c6a6d5b59d4`.
`mise run check` passed 138 server tests, 89 verifier tests and one
doctest with 27 opt-in tests skipped.

Three fresh [device pairs](suite.md#independent-device-checks)
(`d1a4d040ff3ab7f7`, `62a8f6d8f6d25401`, `46a754b3520a192b`)
passed on disposable ext4 guests. The pinned pynfs decoder independently
checked all six sets of captures. Each contained both device types,
four CREATE rejections and eight successful RENAME replies including
replays, plus twelve rawdev comparisons. Both guests observed block
inode 16 and character inode 17 under the new paths. A build swapping
major and minor failed GETATTR in `e80efb8fe794a3b7`. A build comparing
only the major number returned OK instead of NOT_SAME in
`7c3fb7931cff3413`.

The release verifier rechecked fresh runs of tree (`pynfs.0Tv4LK6C`,
16 passes each), special (`pynfs.kDe1sO76`, three passes each) and
special-nodes (`pynfs.rElIImwZ`, two failures each). RNM1b and RNM1c
still stopped before RENAME. Both requests used NF4BLK. Linux denied
CREATE with PERM and GlideNFS with BADTYPE. The new checks remain
separate from those upstream results.

The operation regressions (`ac9a437171ec4c0d`, `8db8be6e2d3a1ce7`)
and directory listing run (`654453a8ea597002`) retain the Linux
differences. Ordinary moves (`9282d173cba43986`), local eviction
(`5a224c90ec354bbb`) and delayed moves (`761c7584bb7db262`) passed.
Other upstream profiles were not rerun with this test executable.
Private archive `target/devices-a22b8ef5838b26751bf7241a1fd8be4b3e50db42.tar.gz`,
SHA-256 `70d88436d88d61462beb39d0f1f7b036accf424ba3c23f390b8bf128e95a1f25`.

## Reopening a leaf during a cross-directory rename

Server `851daea048ebbc196a3f6bf653f2570bac75cb93d6e350cc0568081812621781`
and CLI `7e5ad46185d171270d75ab71f71b787eb10040bde44765f927d2af449866d26c`
are unchanged. Test binary
`19a6ad2bfb98e3f8a1c1dbf6475b5d06876f91747601c64cdf322025c3156abb`
adds the third client. `mise run check` passed 138 server tests, 89
verifier tests and one doctest with 26 opt-in tests skipped.

The [move tests](README.md#moving-directories-between-parents) passed
one ordinary ext4 pair (`b40450c711d938c0`), three pairs with tracing on
GlideNFS (`872f6da1192b11fb`, `dd8936b5271c3c52`, `76c935ce587eb58d`)
and three local runs (`42108a9b42b4b3ec`, `94f4c4d8b8303ef4`,
`fea6b4be1e50e376`). The pinned pynfs decoder independently checked
three distinct sessions and client IDs, both sweeps of 32 handles per
move, the leaf's parent, the ancestry after each move and stale handles.

All 48 delayed renames showed a second thread closing the leaf, reopening
it at its new path, looking up its parent through that descriptor and
closing it before the writer synced the destination. The first trace
checker rejected `76bcbdb7be13927d` because it missed the explicit
`..` lookup. The final version requires that lookup. BusyBox awk
rejected 12 negative controls per trace, including missing or reordered
operations, wrong paths, descriptor or thread substitutions and late
traversal. This establishes the [controlled ordering](protocol.md#renaming-directories)
on this build.

The paired operation runs (`facfb2421483279b`, `8e12fd51fbb0782f`,
`4d095156559a8bb3`) retain the reference replacement and link-count
failures. READDIR (`2f1297111e440d0f`) retains the Linux page-size
failure. `mise run verify` passed RPC, 87 wire pairs including 20 replay
checks, isolation and both mount policies (`ac6eaddc2635d12f`).

The release verifier rechecked 150 fresh paired upstream results.
Both passed 145 cases in extended (`pynfs.EbomMX1c`), tree
(`pynfs.WG0nrUQ7`), special (`pynfs.SPKaKipD`), XDR (`pynfs.EV6fT8eY`)
and errors (`pynfs.br6Vygrq`). Both failed COMP3, RNM8 and RNM9
(`pynfs.hxypIGXH`) and RNM1b and RNM1c (`pynfs.zgsQyyLt`). The
independent [24-vector check](protocol.md#utf-8-tags-and-component-names)
passed each fixture's documented policy (`ef4f8012ed86513b`). The
[device cases](suite.md#creating-and-renaming-special-files) again stopped
at CREATE. Neither result changes those five upstream failures.
Private archive `target/churn-b2e4c96f9f9a906473654ad349d3674ef26f0a04.tar.gz`,
SHA-256 `35c7d38ca19081c93a68c41c9b798e8d91fd93bef144a84f0bf973e5e6bf6cd6`.

## Directory replacements and parent lookup

Release server `851daea048ebbc196a3f6bf653f2570bac75cb93d6e350cc0568081812621781`,
verifier `7e5ad46185d171270d75ab71f71b787eb10040bde44765f927d2af449866d26c`
and test executable `148abfe647795586b89df1d712bd1a5335e19a3568a8d6a9c2e343296b5177ac`.
`mise run check` passed 138 server tests, 89 verifier tests and one
doctest with 26 opt-in tests skipped.

The [replacement checks](protocol.md#renaming-directories) rejected
Linux in `cbededdb2448c0bb` and the previous release in `adf9f8e73d78ad4f`.
Both returned ISDIR, NOTDIR and NOTEMPTY. The new server returned EXIST
for all three conflicts and their replays on tmpfs (`330de1395446868d`,
`cb3f644775b3a9a4`) and ext4 (`0b07c64e01d3358c`). Both fixtures
returned NOTDIR for invalid parent handles and NOTEMPTY for REMOVE.
The Linux replacement differences and link-count change collision are
reported separately in the verdict.

The [two-client move tests](README.md#moving-directories-between-parents)
ran on four fresh ext4 pairs (`726247ab1085b04c`, `03f20a745e152880`,
`18ea5e6fcf4fec57`, `ff2f46dc6bd6a3ae`). The pinned pynfs decoder
independently checked both sides of each move. Overlapping LOOKUPP
returned the old/new parent 63/1 times on GlideNFS and 44/20 on Linux.
After each completed move both servers followed the original leaf through
the new parent to the pseudoroot and stopped with NOENT.

Three 64-descriptor runs (`89133ff9df9f0d42`, `567d1f32a1ecdc63`,
`56bb21e6e709efe6`) preserved both inode identities over 48 moves with
full subtree eviction followed by separate parent eviction. A modified
GlideNFS returning the volume root for an evicted parent failed in
`d45226c1d5e03b6a`. The decoded compound ended after nine operations
instead of thirteen, skipping the actual parent and d000. The separate
READDIR run (`71f5dead2e968f5d`) retained the Linux page-size failures.

`mise run verify` passed RPC, 87 wire pairs including 20 replays,
isolation and both Linux mount policies (`8655101522bafb26`).
Both servers passed 145 distinct upstream cases across fresh extended
(`pynfs.Fa8mfTpf`), tree (`pynfs.zRX0cJdP`), special (`pynfs.OdeC4wZt`),
XDR (`pynfs.6hbmENTT`) and errors (`pynfs.mFtCLX25`) runs. The release
verifier rechecked each capture. The separate cross-fs comparison
(`pynfs.ZSRHTNxr`) failed on both unmodified drivers before LKPP4 ran.
The adapted CLI passed LKPP4 on both, excluded from the 145.
Private archive `target/parents-0c422a9c61d3a52dab54eb644822fd49225e2cfd.tar.gz`,
SHA-256 `3114cca4eb34b68393af010620b631d7729b6e571f5c4f9d2452060c3e122a37`.

## Directory continuation during rename

Release server `33702fb787b144d0b55996ef3b4f538d05659b44add310e9e7c85fea030ed6df`
(unchanged from the resize run), verifier
`4d0cb9e38e92a2ce5d801af088d0cbc1d50def09d06ee4fe88b569d8bf613f4e`
and test executable `8104cac84972b716a5ea7efc4da5f430009df1c384dc75bab55fa9d7a02e726c`.
`mise run check` passed 137 server tests, 89 verifier tests and one
doctest. It skipped 24 opt-in tests.

The [two-client test](README.md#full-slots-and-paginated-directories)
ran on four fresh pairs of ext4 guests (`82204c8af40659cc`,
`8a855a1ce9b553e5`, `31cb199ebce8ba10`, `4e1b92bdb46ded6f`). The pinned
pynfs decoder independently checked all eight reader captures. Across
64 overlapping READDIR and RENAME requests per server, GlideNFS returned
48 pre-rename and 16 post-rename listings. Linux returned 29 and 35.
No listing mixed names. Guest observations checked the marker's size,
link count, content hash and final removal.

In each run GlideNFS rejected 18 stale continuations and one altered
verifier with NOT_SAME. All 112 undersized requests returned TOOSMALL.
Each Linux run had 32 [page-size failures](protocol.md#directory-continuation).
The initial Linux captures retain the UINT64_MAX cookie difference
(`702d0396e8b2f992`), altered verifier (`f544eb42fa3fd9ce`) and first
size failure (`9842347236de04b9`). The verifier rejected two deliberately
broken servers, one accepting stale cookies (`743fd7ab5d40f299`) and
one returning the old name after a rename (`8d8709c26a2a4086`).

The 1002-name local pagination test passed (`aba8ef38768931d6`).
The tmpfs and ext4 operations runs (`bccf293b66ecaca7`, `04ef829efd2d70d6`)
retain the Linux link-count change discrepancy. `mise run verify` passed
RPC, 87 wire pairs with 20 replay checks, isolation and both Linux mount
policies (`6d5d65ea60025c0b`). Both servers passed the 114 extended cases
(`pynfs.VpJlkWFD`). Rechecking the tree, special, XDR and error captures
from the [resize run](#guarded-resize-and-file-size-limits) adds 31 distinct
paired passes on this server binary. Those 31 were not rerun live.
Private archive `target/readdir-d92e6a2679a9a8dfefd2d36bcfae0a88a5492292.tar.gz`,
SHA-256 `bb1043b85edb149b8c17c63d1355b59994e9faf91ea0eaa50274fd688f88aaae`.

## Guarded resize and file-size limits

Release server `33702fb787b144d0b55996ef3b4f538d05659b44add310e9e7c85fea030ed6df`
and verifier `35803bcc5d9e7f94395bb0d6ca05c13d289a8ca59b68eae19dc1031c6418eb50`.
The workspace check passed 137 server tests, 88 verifier tests and one
doctest with 23 opt-in tests skipped.

Before the fix, the server returned IO on an over-limit SETATTR
(`a7d0170ef8b83378`), ISDIR for a directory (`7780e449772c6f95`) and
NOTSUPP for a symlink (`5364e62dce40b1a5`). The intermediate version
still returned IO for an oversized guarded create (`301bfdb2bc705d3f`).
The final verifier rejected the previous release at the symlink check
in `a8750a989caf0ec0`. It rejected a modified build that wrote 0xa5
at offset 37 immediately after extension to 4105 in `e9ab0c3cb8ad98e3`.

The [resize sequence](protocol.md#resizing-files) passed with direct
tmpfs witnesses (`56a0fdb82c9d5e76`) and on the two ext4 guests
(`10a99d9b06dbcacc`). Both runs retain the Linux link-count change
collision. The pinned pynfs decoder independently checked both guest
captures. READ reply 239 returned the original 37 bytes and 4068 zeros.
Reply 253 after truncation and re-extension contained 4096 zeros.
Both reported maxfilesize 4398046510080 and returned FBIG for the
next byte, UINT64_MAX and oversized OPEN (268, 271 and 280). Linux
left a mode-0000 file after OPEN and acknowledged an ineffective symlink
mode update. GlideNFS did neither. The local offset-limit test also
passed on 4096-byte-block ext4 and tmpfs.

The separate `live_readdir_pagination` test (`3cd79cc12e56e618`)
enumerated 1002 entries in 334 and 167 pages. It checked retries,
continuations, stale verifiers after rename and descriptor use.

`mise run verify` on the staged tmpfs checkout passed RPC, 87 request
pairs including 20 replays, isolation and both Linux mount policies
(`1cc08715a46a4dac`). The operations verdict (`679d935adc0813de`) retains
the Linux reference failure. The release verifier rechecked 145 distinct
upstream passes per server across extended (`pynfs.tBfjgo3G`), tree
(`pynfs.CxBTovO5`), special (`pynfs.DHNJkZ2n`), XDR (`pynfs.FBv96cYF`)
and errors (`pynfs.3mekOhNF`). Other profiles require reruns. Local
wire and driver evidence is in
`target/resize-2c1556a3217366e353775a6e03361fd3e0fa26e4.tar.gz`,
SHA-256 `506f821db8c66b08f0985c4dca064cc468fab2e805bd7ed93cc711fbedc4b2d8`.

## SETATTR for special files and restoring owner permissions

Release server `87a5ec84f3f08a6bf9ad1d330909f7fecff3103589b8e29749012d43c5f70ce5`
and verifier `90209a3aeffc234959e4f636dec0744981bb246b641accd465f7ccc2b3ff7ea7`.
The previous server returned WRONG_TYPE on the first FIFO mode change
in `bdb503458ae9e428`. Adding the earlier mode 0000 → 0600 transition
on a regular file exposed ACCESS in `d11c9bd3332f65e1`, reproduced by
the release verifier in `2654125960444958`.

The first fix timed out restoring 0600 on the shared host filesystem
(`9c0a3723aedfc861`). After switching to a file-local flush where
possible, that transition passed. The first FIFO change still timed
out in `1da5bb2b8efa5de5`. Neither attempt counts as a pass.

Run the [mode checks](protocol.md#mode-updates-on-pinned-inodes) with
`glidenfs-verify conformance "$CANDIDATE"` and
[live_ext4_operations](README.md). The release verifier checked the
intermediate inodes on tmpfs in `1109e173954740c1`. The additional
test ran the operation sequence on separate disposable ext4 guests
in `9cd1c2a70a03ca41`. Both runs passed the new mode cases, including
replays. Both recorded the Linux hard-link change collision. No
shared-disk latency or crash durability claim follows from these runs.
The workspace check passed 136 server tests, 87 verifier tests and one
doctest with 23 opt-in tests skipped.

The pinned pynfs decoder independently read XIDs 123–140 from each
ext4 capture. Successful SETATTR replies returned only bit 33. Each
replay preserved change. XIDs 130 and 139 returned status 10083 with
no applied bits. The release verifier also rejected two deliberately
modified debug builds from private copies of the same source.

* `a363b0f1d83261ce` skipped the FIFO chmod in `chmod_pinned` but
  returned success. The verifier detected the stale mode at pair 124.
* `98cc03cfee83ce87` set the applied mode bit after a failed FIFO
  update. The verifier rejected the incorrect bitmap at pair 130.

An initial attempt at `mise run verify` stopped at pynfs setup
(`pynfs.CW765Iz5`, missing setuptools). That attempt is uncredited.
With the prepared Python environment and a tmpfs checkout the rerun
completed RPC, 87 wire requests with 20 replay checks, two-volume
isolation, both mount policies (`9c352f7f1d7ce761`) and extended pynfs.
The operations verdict (`61743c6fc46d3bb3`) retains the Linux change
failure. The release verifier rechecked 145 distinct passing cases
per peer across extended (`pynfs.UV4HJgns`), tree (`pynfs.x5MlhmWN`),
special (`pynfs.GunlXEUN`), XDR (`pynfs.G38kLSDd`) and errors
(`pynfs.EuMJTOrM`). The Linux symlink mode discrepancy remains.
See the [profile commands](suite.md) for reruns.

The upstream failures on this server include the following.

* `pynfs.UEoYaSOB` failed COMP3, RNM8 and RNM9 on both servers.
  `live_utf8_vectors` checked all 24 vectors on each guest in
  `51639ca0410d65d1` with zero deviations from the [byte-name and tag
  policies](protocol.md#utf-8-tags-and-component-names).
* `pynfs.he42IKT5` failed RNM1b and RNM1c before RENAME. Both asked
  for a block device. Linux returned PERM and GlideNFS returned BADTYPE.
* `pynfs.eyCkUJch` failed before LKPP4 with the stock Python CLI. The
  adapted CLI passed LKPP4 on both peers.

## Hard links and file identity

Release server `62a792cf73ab69fa49e5abaeeb282a0fac8e0d77dba2014fe0a6bf37d1f94f97`
passed the [link checks](protocol.md#hard-links-and-file-identity) in
`88dc9cec1f45f3e3` with verifier
`bdc143316f4cbaf396ed9639b59eb9cf41c55562595e7336e864821a9e869bd2`.
The same verifier rejected the previous server `643ef51f` in
`cfe8939068e2fe07` for NOTSUPP instead of ISDIR. Run
`glidenfs-verify conformance "$CANDIDATE"`. The workspace check passed
136 server tests, 86 verifier tests and one doctest. It skipped 22 tests.

Linux reused change across a link count change in `a6a197188cef003b`,
`792c3c363e7e1772` and the release run above. This is intermittent.
Linux produced three distinct values in `74dedde0b6f4ae92`. In
`8cd36c1c143a7cf2`, decoding GETATTR replies 92, 97 and 105 with
pynfs FancyNFS4Unpacker confirmed the following for the same file
on each server.

| Server | Link counts | Change values | Metadata time |
| --- | --- | --- | --- |
| Linux | 1 → 2 → 1 | 1930227334304264966 throughout | 1797664290.620000000 throughout |
| GlideNFS | 1 → 2 → 1 | 1797664291144373574 → 1797664291144373575 → 1797664291144373576 | 1797664291.416395644 then 1797664291.532405057 twice |

The Linux result is a reference failure for change detection. The local
inode witness applies only to GlideNFS. The cross-filesystem errors also
differed (ROFS on Linux and XDEV on GlideNFS).

On this server `mise run verify` passed RPC, 87 requests including 20
replay checks, isolation and Linux mounts with both cache policies
(`f8c44200765cdbc0`). Only two of 87 replies matched byte for byte.
The release verifier rechecked the extended (`pynfs.3cIFwnDy`), tree
(`pynfs.hOGawyab`), special (`pynfs.iQ7aYxSi`) and XDR (`pynfs.hMVBm31F`)
profiles. Both peers passed those 136 cases. The Linux symlink mode
discrepancy remains. This run does not qualify the other 130 cases.

## Attribute direction and bitmap length

Server `a1c509cc` rejected GETATTR with a five-word padded bitmap as
BADXDR in `f3b902bfc0978c3e` and accepted time_access_set on GETATTR
in `4a97bd4c9b9a6183`. The tests also reproduced the wrong status on
read-only updates. Linux omitted layout_hint on GETATTR in
`2806e0807af1d6af` and rejected a padded READDIR bitmap in
`f6356b5e8934a1af`. See [the peer expectations](protocol.md#attribute-direction-and-bitmap-length).

Server `643ef51fbf05b15de6e9584fb22812300da9256b96237413cf96cf10d77315ce`
passed the paired checks in `472f9ce2dcf326de`. Run
`glidenfs-verify conformance "$CANDIDATE"` and
`cargo test --locked -p glidenfs volume::attrs::tests`.

The staged release verifier
`814963f51c16ac8457f45f8542134ed8a42ee0fa3ae5c970c245a9e90e0cbdf3`
passed `conformance` in `de613fadf3a62ebd` and rechecked the paired
extended (`pynfs.mSMzVRy3`), tree (`pynfs.oO19pLaX`), special
(`pynfs.uy2of06G`) and XDR (`pynfs.wvJCh9I6`) cases. All 136 passed
on each server. The special profile retains the Linux symlink mode
discrepancy. The workspace check passed 135 server tests, 84 verifier
tests and one doctest with 22 opt-in tests skipped.

On the same server the debug verifier in `mise run verify` passed RPC,
paired operations, 87 scripted requests with 20 replay checks, two-volume
isolation and Linux mounts under both cache policies (`6fe6304a21b5de98`).
The other profiles still need reruns for this binary.

## Pinned profiles and independent checks

The release server was
`a1c509cc1db76f97ec1970d036653d4d044497d44e246b93ec2bc91e32b40107`.
At `bdd0cd6`, `mise run verify` passed RPC, both operation profiles, the
87-pair script with 20 replays, two-listener isolation, two Linux mounts
under each cache policy and the 114 extended cases. Two of 87 replies
were byte-identical. The fresh REBT5 run `pynfs.iIFP16bw` passed on both
peers. Earlier `pynfs.ljy366hf` had a Linux PASS row but lacked a driver
status and a second capture. That interrupted attempt earns no credit.

The [identity profile](identity.md) ran eleven cases on the same build.
Linux passed all eleven. GlideNFS had six passes, four failures and one
dependency omission. Running CSESS6 independently exposed a fifth failure.
The AUTH_SYS fixture cannot prove authenticated caller separation.

The [case selector](suite.md#selection-and-gaps) has a route for every
registered ID. The additional 70 standalone runs used the same server
and Linux fixture `508ec98a9c3eb91a9d3ab6d5231887c20d7279056a13720eeebd12a90c607c36`.
The local capture index is `target/remaining.VHIgFLpU/done`. The driver
used a private working snapshot of the verifier with SHA-256
`2d202ee101a6faef6daaf2c759c17ba8a8aa9e2614505f9da2bd6a438a16f883`.
The checks evolved after capture. The raw results did not change.

* All 18 minor-version-2 runs stopped at EXCHANGE_ID on both fixtures
  with MINOR_VERS_MISMATCH and zero operation results. No case body ran.
* [37 layout cases](layouts.md) stopped before a grant, including two
  Linux PASS rows without device operations.
* [13 delegation cases](delegation.md) produced no GlideNFS grants.
  The [two lock cases](notify.md) exposed a stub and a missing expiry
  witness. None of these 70 comparisons establishes a positive feature
  result on GlideNFS.

These observations span multiple test runs. A complete rerun of one
release candidate and verifier is still required.

Release verifier
`07e4eb42ee660c4eee793fff3b1a98d2b83cf279dca21ce599c5c92b4fb25b1b`
passed paired `conformance` in `a1691dd8a39ef6c5`. It rechecked all 70
standalone pairs, both identity runs and EID50, preserving their negative
results. It rejected five altered DSESS9006 capture pairs for the expected
reasons, including wrong port, scratch path, role, executable hash and
missing tagged requests. It also accepted the saved extended, REBT4c
and REBT5 pairs. `mise run check` passed 133 server tests, 83 verifier
tests and one doctest with 22 opt-in tests skipped.

## EXCHANGE_ID state protection

The previous server `83f76bfc` accepted trailing data before changing the
pending client record in a unit test. The new test checks the original
client can still establish its session after each rejection. The independent
wire check failed on the old binary in `e034fabecea7cab4` with NOTSUPP
on an unsigned machine credential offer.

Server `a1c509cc1db76f97ec1970d036653d4d044497d44e246b93ec2bc91e32b40107`
passed the paired wire check in `aa768ab1680211d7`. The old and new
[pinned EID50 comparisons](protection.md) in `pynfs.crfSUQAF` and
`pynfs.nZTyxmcY` failed on both peers before SET_SSV. Neither proves
authenticated state protection.

At `21c05ee`, the release verifier
`0edbf26c5b1e57bad5702be6b2f9df6b71f9f348243cf03b20ffd8b390e95246`
passed `conformance` in `a2aec8964f515ef1` with the same `a1c509cc` server.
The verifier replayed both failing EID50 runs and accepted all 114
`--extended` cases in `pynfs.KKe0JvA0` and all three `--xdr` cases in
`pynfs.my9KNtOo` on both peers. `mise run check` passed 133 server tests,
72 verifier tests and one doctest. It skipped 22 opt-in tests.

The follow-up `conformance` check adds a GlideNFS-only regression for
an extra word after the final EXCHANGE_ID argument. The old server
returned BADXDR and then STALE_CLIENTID on the original client's
CREATE_SESSION in `4bb6bb679169d24d`. On the same request sequence
in `570ee910f4914f2a`, the revised server returned BADXDR, confirmed
the original client and allowed clean session and client teardown.
No Linux trailing-data behavior is inferred from this comparison.

## Published checkpoint 5ad723a

This is a development checkpoint with outstanding conformance failures.
The exact staged tree passed `mise run check` with 131 server tests,
70 verifier tests and a doctest. It skipped 22 opt-in tests. The release
server was `83f76bfcc27e35ae48bc275d2529f9434562fbee345c5bd6b376eaa61f0fc643`
and verifier `f921f49724d90111e91f88b7861364e67db1695603118a5d199cecb7ceeffc6b`.
The live `conformance` command passed both peer-specific profiles in
`e2265e6459793cb7` including the [lock conflict during client replacement](notify.md).
The [identity review](identity.md) records eleven cases still missing
independent evidence with distinct principals. No full qualification run
has passed for this checkpoint.

## Namespace, delegation and lease checks

Server `83f76bfcc27e35ae48bc275d2529f9434562fbee345c5bd6b376eaa61f0fc643`
and release verifier `46c058e02280de1329f1ee47958804306b25c2b045a11c1a913d4ccf1855aae7`
passed the paired conformance command in `15c34421ba950f8e`.
This is an intermediate result. The workspace check passed 131 server
tests, 67 verifier tests and one doctest, with 22 ignored.

* [Namespace checks](protocol.md#namespace-and-security-discovery)
  caught the previous server `492288f5` returning BADXDR for a valid
  256-byte name in `2e6c2f755c4b499f` and SYMLINK for SECINFO_NO_NAME
  on a symlink in `65a430db3193b8a8`. The fixes returned NAMETOOLONG
  and NOTDIR respectively. Linux still returned SYMLINK and also used
  the superseded RESTOREFH error for a missing saved filehandle.
* [Conditional cases](conditional.md) checked nine OPEN combinations,
  six OPEN plus LAYOUTGET sequences and all subsequent READ and CLOSE
  operations on each peer. Both reported their original roles when asked
  for an MDS. No positive layout or delegation grants were established.
* [Courtesy captures](courtesy.md) came from the pinned tests with
  separate guest runs and a private selection of one case at a time.
  The release verifier rechecked both. COUR7 (`pynfs.XRqdkYku`) passed
  on both servers with 1,000 writer OPENs. Linux returned DELAY once
  on the final conflicting OPEN. In COUR1 (`pynfs.rUQhpZoF`) Linux
  allowed LOCKU after 24 seconds. GlideNFS returned BADSESSION at
  SEQUENCE after 180 seconds. Preserve the upstream warning.

On `492288f5`, both RNM1b and RNM1c failed at block device creation
before RENAME. Linux returned PERM and GlideNFS returned BADTYPE.
The original LKPP4 CLI rejected the path on both sides. With the
[documented path adapter](suite.md), the unchanged test passed on both
in `pynfs.Bc58lnvM`. The later namespace checks independently established
that the path crosses a filesystem boundary.

## Conformance work in progress

These builds are intermediate. Results apply only to the listed binaries.
The release server was `05f40a8be5b8f3f859a8b8437cc9958d3381f7913ed7a3fb85d1543e20117709`,
the release verifier `64bbf219b5af61ad0165b17583a7571af20607820f2ffc9f2f2c633d9bc257ac`.
The live drivers build a debug verifier. `mise run check` passed 129 server
tests, 53 verifier tests and one doctest. The 22 ignored tests earn no
credit from that command.

* `mise run verify` passed RPC, COMPOUND, 87 wire cases with 20 replays,
  isolation, Linux mounts under both cache policies and the 113 extended
  pynfs cases. The [paired runs](suite.md) with `--tree`, `--special`,
  `--xdr`, `--errors` and `--session-errors` passed another 38 on both
  servers. DSESS9001, CSESS20 and CSESS21 passed on GlideNFS and failed
  on Linux. Keep the reference failures visible.
* Paired lease cases (five), REBT1, REBT2a–c, REBT3a–c and REBT4a–c passed. Editing
  the driver during execution interrupted its final comparison on the
  lease and REBT2a runs. Both captures were complete on each side.
  The saved release verifier passed `suite compare-lease` on
  `pynfs.5JAaM5yv` and `suite compare-reboot REBT2a` on `pynfs.lOrEK2Ce`.
* COMP3, RNM8 and RNM9 failed upstream on both. Linux accepted the first
  tag. GlideNFS rejected seven malformed tags before accepting the
  well-formed U+FFFE. Both returned NOENT for the missing source and
  accepted the first destination. The [independent test](README.md#utf-8-tags-and-byte-preserving-names)
  exercised all 24 vectors and passed on both sides with separate tag
  expectations. It checked slot reuse, names, handles and 72 guest
  observations of directory names and inode identity per side.
  Capture `a190940a10aba1f2` follows `0fa6d93165b2148d`, which caught
  23 malformed tags executing RENAME on the previous build.
* `python3 -B verify/restart.py "$server"` passed alone and with each of
  `--namespace`, `--edges`, `--isolation`, `--enrollment`, `--expiry`.
  The [revocation check](kerberos.md) passed with unsigned control
  `fdf5464f7bb8c552a9f36b7e6e245269f66b8191212a09dcc86cca0d8695ff2d`.
  On `d454160c` an acknowledged revocation without reclaim tracking
  was lost after SIGKILL. The fixed server persisted it across restart.
* [Recovery checks](restart.md) explored 4,517 Stateright states and
  2,048 terminal histories, including all 576 original histories.
  Five separate mutations produced counterexamples for lost expiry,
  retained retired records, participant reclaim, missing participants
  at grace start and failed installation rollback. Verus verified four
  checks on the production decision functions and rejected the participant
  reclaim mutation. These bounds exclude intra-operation schedules.

### CREATE_SESSION channel negotiation

The server above accepted a ten-byte callback request limit on the
first CSESS29 call. After fixing admission, server
`492288f5358fd2fa27cecd112c31614f4f8046ce66fd8bb48ccf7463e8027de8`
and Linux fixture `508ec98a9c3eb91a9d3ab6d5231887c20d7279056a13720eeebd12a90c607c36`
ran `bash verify/pynfs.sh --session-limits "$src" "$server"` in fresh guests.
CSESS22 passed on both, with grants of 16 and 30 of 2,049 requested slots.
CSESS29 saw TOOSMALL on every undersized offer on both. The corrected
offer reused the same CREATE_SESSION sequence. Linux returned OK.
GlideNFS replayed TOOSMALL and **failed CSESS29**. The
[lifecycle regression](../crates/glidenfs/src/session/lifecycle.rs)
also checks a new sequence with a valid offer. The paired result
does not establish allocation behavior for distinct requests.

On the same `492288f5` server, release verifier
`103a811df320a49e3fbff373cd84b22f07cda1a79f58b33624bb53a05154bf66`
passed the eight session error cases from `pynfs.7Y4SvnUT` including
EID1b. The requested data-server role did not change either server's
advertised role. `mise run check` passed 130 server tests, 57 verifier
tests and a doctest. `mise run verify` passed the live profiles,
including both mount cache policies and the 113 paired extended cases.

The [optional-operation comparison](protocol.md#optional-operation-refusals)
ran with that release verifier in `eb1ffabc7f2bb0c0`. A second reviewer
decoded both captures through pair 66 with the pinned pynfs XDR decoder.
All ten GlideNFS refusals were NOTSUPP and stopped after the third
result. Linux differed on six operations, including two responses
outside the RFC error table. The old summary line said MATCH for this
profile when each peer matched its own expectations. The next verifier
prints the differences explicitly.

### Extended verifier and independent decode

Server `492288f5358fd2fa27cecd112c31614f4f8046ce66fd8bb48ccf7463e8027de8`
and verifier `78e73229936dd30fd5e600d49dfb942d2e89f925ef13ac677d7b6ef6a4521380`
passed `mise run check` with 130 server tests, 59 verifier tests and one
doctest. The command ignored 22 other tests. The [live conformance
command](README.md) recorded `6aca75d73776d83a`. Pinned pynfs
`NFS4Unpacker` decoded all request and response bodies through pair 71.
Pairs 57–66 confirmed the ten optional operation results above. Pairs
67–71 covered the five prohibited operations. Both returned NOTSUPP
and stopped before GETFH except Linux RENEW, which returned STALE_CLIENTID
and also stopped. That Linux status conflicts with RFC 8881 §15.2.

The release verifier rechecked these [paired captures](suite.md).

| Local capture | Profile | Linux upstream | GlideNFS upstream |
| --- | --- | --- | --- |
| `pynfs.pfM1Yx7Z` | extended, now includes DELEG9 | 114/114 | 114/114 |
| `pynfs.7Y4SvnUT` | session-errors | 8/8 | 8/8 |
| `pynfs.JtFeowdr` | session-limits | 2/2 | 1/2 |
| `pynfs.3K5IapvG` | callback-parameters | 2/2 | 0/2 |

CSESS29 remains red. CSESS16 and CSESS16a passed the independent
[missing-handle check](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
on GlideNFS, which returned NOENT. Linux returned OK and failed that
check. Both upstream tests require OK. These are separate verdicts.
The 179 selectable cases across all profiles do not establish a complete
run on one build.

## Signed Linux and GlideNFS trials on persistent GlideFS

Use the [paired commands](linux/persistent.md#signed-server-comparison-on-persistent-storage).
The release server was `d454160ce55c97b0005e6253fbe47e1c5073cb5cc17532ee4abdbdc55dc6153a`,
the verifier `87b641055140f862764a78ae78cfd30977480ea7b4fdb01fd467d98c838bff43`
and GlideFS `2885cf718f547d6ac19d940eca3f06c6cd30075111263d189fe8e793338444f2`.
The storage fixture used local MinIO `7c5bd851` with the conditional
DELETE adapter `878e2ebf`. Each side ran on fresh storage with
a drained seed, one principal, one volume and a 15-second schedule.
Linux ran first in each pair with four nfsd threads.

Each cycle used two lookups, a 4 KiB read, a 4 KiB write, COMMIT and
a 64 KiB read. Every completed write returned UNSTABLE. The first
count is completions within the window, the second includes draining
the backlog. Times start at scheduled arrival. CPU includes setup and
teardown. The VM columns cover QEMU and the NFS guest together and
exclude the separate storage guest.

| Sessions @ offered cycles/s | Server | In window / total completed | p50 / p95 / p99 ms | VM / client CPU s | VM peak KiB | COMMIT share |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 @ 8 | Linux | 120 / 120 | 29.64 / 79.48 / 87.91 | 0.95 / 0.08 | 223,740 | 92.8% |
| 1 @ 8 | GlideNFS | 120 / 120 | 77.94 / 184.67 / 228.48 | 0.93 / 0.09 | 217,000 | 94.3% |
| 16 @ 64 | Linux | 661 / 960 | 2,224.89 / 7,842.43 / 8,859.98 | 4.03 / 0.67 | 227,128 | 39.6% |
| 16 @ 64 | GlideNFS | 957 / 960 | 49.38 / 112.92 / 160.32 | 4.27 / 0.68 | 225,696 | 91.0% |

Both servers finished 120 and 960 cycles, respectively, and both
recovered the expected 1 MiB file after storage SIGKILL with the cache
disk intact. SHA-256 prefixes were `4f40975dabba` and `71ace7d90e94`.
An independent calculation checked the raw timing percentiles and
regenerated each file from the last 16 writes per active session.
The check also covered unused bytes and the unchanged item. Linux
returned WRONGSEC on the unsigned namespace probe. GlideNFS refused
the unsigned RPC before namespace access.

In the shared trial, Linux drained 299 late cycles and GlideNFS three.
Actual rates including that time were 41.19 and 63.94 cycles/s. The
host's 10-second I/O pressure reading (`some`) was 99% during the pair.
A previous traced run with a debug driver finished all 960 on time on
each server. An earlier 8/s release pair using verifier `58ba5585` also
recovered correctly with p99 of 71.55 ms on Linux and 134.19 ms on
GlideNFS. COMMIT share is the fraction of summed client stage time.
It includes waits throughout the storage path.

**Single session at 64/s failed on both servers.** Of 960 scheduled
cycles, Linux completed 736 in the window and 939 before stopping,
leaving 21 unissued. GlideNFS completed 165 in the window and 279
before stopping, leaving 681 unissued. Both hit the ten-second
backlog limit. COMMIT accounted for 23.03 and 23.74 seconds of the
roughly 25 seconds on Linux and GlideNFS, respectively. Neither
trial reached recovery. An earlier debug attempt had 689 unissued
on Linux and GlideNFS failed to start until the guest Kerberos
configuration became readable by its service user.

These are local diagnostics. The fixed order, variable host load
and single pair per profile cannot establish parity or a winner.
The storage cut followed readback and teardown. It did not test
failure at the instant of COMMIT or loss of the cache disk.

`mise run check` passed 128 server tests, 48 verifier tests and one
documentation test, with 21 ignored tests. The private-realm signed
reply check passed separately. Default verifier tests and Clippy
passed. The candidate hash in each guest matched the recorded
snapshot. The storage image and replay digests verified on every
completed recovery.

## Signed load with recovery enabled

The [signed multiplexing commands](README.md#signed-multiplexing)
used server `d454160ce55c97b0005e6253fbe47e1c5073cb5cc17532ee4abdbdc55dc6153a`
and verifier `d034bbd3476c5bce463ad1fc553085d2113a1df28703cb64182c10eaeb6e16be`.
Each row is a fresh process on the same busy host and local ext4.
The two schedules offered 640 and 1,024 six-RPC cycles per second,
respectively, for 15 seconds. Times run from scheduled arrival through
completion. The rate includes any time to finish a backlog. Late counts
completions after the window. Peak is the server's reported VmHWM.

| Sessions / volumes | Mode | Cycles/s | p50 / p95 / p99 ms | Late | Server / client CPU s | Peak KiB | COMMIT share |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | krb5i | 638.4 | 7.66 / 23.34 / 81.51 | 23 | 5.00 / 4.06 | 19,428 | 79% |
| 64 / 4 | AUTH_SYS | 630.4 | 8.55 / 24.28 / 114.71 | 43 | 3.17 / 2.32 | 9,872 | 80% |
| 64 / 4 | AUTH_SYS | 633.3 | 8.27 / 24.91 / 42.13 | 35 | 3.27 / 2.46 | 9,856 | 78% |
| 64 / 4 | krb5i | 414.0 | 8.22 / 31.87 / 913.04 | 177 | 5.22 / 4.30 | 19,568 | 57% |
| 256 / 256 | krb5i | 1,023.8 | 8.66 / 69.75 / 158.37 | 10 | 8.45 / 7.28 | 64,680 | 75% |
| 256 / 256 | AUTH_SYS | 667.8 | 262.46 / 4,559.14 / 5,403.87 | 2,502 | 5.18 / 3.56 | 32,428 | 85% |
| 256 / 256 | AUTH_SYS | 1,024.0 | 9.30 / 135.63 / 192.38 | 1 | 5.09 / 3.71 | 32,332 | 86% |
| 256 / 256 | krb5i | 1,023.7 | 6.47 / 15.56 / 57.35 | 3 | 8.03 / 6.68 | 64,844 | 77% |

All 99,840 cycles completed, including 2,794 late. No cycles failed or
went unissued. All writes returned UNSTABLE. All 1,040 backing file
pairs matched, recovery snapshots were empty after client teardown,
and shutdown took 101 to 990 ms. A separate calculation over the raw
timestamps reproduced the queue, service and scheduled percentiles.
It reconstructed each file by finding the last generation written to
each 4 KiB page and checked the bytes and manifest digests.

COMMIT share measures its fraction of summed client-side stage time.
The extra server CPU in the two signed runs combined was 59% at 64
sessions and 60% at 256 sessions, including setup and teardown.
The 64-session signed repeat saw dispatch queue p99 reach 625 ms.
The first 256-session AUTH_SYS run reached 4,878 ms. Jain's index of
the per-volume fraction served inside the window stayed at or above
0.999411, even with the large backlog.

Host I/O pressure varied, and a verifier test build overlapped part
of the 256-session series. There are only two runs per condition.
These observations do not establish the cause of the stalls or rank
the modes by latency. The signed profile used one Kerberos principal,
warm extents and a separate GSS context per session. Matched Linux
nfsd measurements at these two scales on persistent GlideFS remain open.

The signed reply check accepted the two valid controls and rejected
an incorrect XID, wrong verifier flavor, invalid verifier MIC, invalid
body MIC, signed sequence mismatch and trailing XDR. The default
verifier passed 47 tests. The all-feature check passed 128 server,
47 verifier and one documentation test. The reply check requires
the private realm and was run separately.

## Grant revocation after server and storage crashes

Signed release SHA-256 `d454160ce55c97b0005e6253fbe47e1c5073cb5cc17532ee4abdbdc55dc6153a`.
Default build `e396e9e80bcc31c2059b35eafa2cbb7c3e99bfb21206b10961110d94715aacd1`.
Reproduce with the [Kerberos and crash tests](kerberos.md#revocation-across-restart).

* On `60004cd3`, the revoked principal could write again after SIGKILL
  and restart. A storage cut after acknowledgment also recovered both
  keys and the random witness with no marker. On `d454160c` the retired
  listener closed connections across changed ports, principals, modes
  and the switch to the default build. The other principal completed
  signed WRITE, READ and COMMIT with a backing file check. Separate
  signed tests passed live cutoff, replay, two-export grace isolation,
  restart, lock reclaim and handoff.
* During an injected five-second sync delay, `cc03a873` still had both
  ports listening 1.5 seconds after controller EOF. On `d454160c` both
  had stopped by then. With the controller present, the other grant
  finished revocation while the first directory sync was still pending.
  Injecting EIO into either sync returned `REVOKE_FAILED` twice on two
  commands, kept the listener denied and left its neighbor responsive.
* Both `nfs` and `nfs-drained` passed on the
  [GlideFS c985c3f3 build](#storage-rerun-with-glidefs-c985c3f3),
  local MinIO `7c5bd851` and conditional DELETE adapter `878e2ebf`.
  Both recovered a zero-length 0600 marker with one link on the first
  export, none on the second, and matching key and witness digests.
  A new VM served only the second listener on the replayed copy.
  Both directories shared one underlying volume. Both trials retained
  the cache disk. No claim about object-only recovery follows.

`mise run check` passed 128 server tests, 47 verifier tests and one
documentation test. The default library passed 125 tests. The separate
release recovery model passed 576 histories. All eight additional
live load and backchannel tests passed. `mise run verify` passed the
wire, isolation and mounted profiles and 113 paired pynfs cases.
Other cases and performance results below belong to earlier binaries.

## Release `60004cd3` and Linux nfsd

GlideNFS passed 170 distinct [pynfs cases](suite.md) individually.
167 passed on both servers. Linux failed CSESS20, CSESS21 and
DSESS9001, so the two [callback and binding comparisons](suite.md#callback-probes-and-connection-binding)
remain failed. 96 of 266 cases remain outside the runnable profiles.
The following counts come from rechecking all captures against the
same candidate SHA-256 recorded below.

| Profile | GlideNFS | Both |
| --- | ---: | ---: |
| Extended | 113 | 113 |
| Existing and newly created special files | 19 | 19 |
| Errors, session errors and XDR | 19 | 19 |
| Lease | 5 | 5 |
| Reboot | 11 | 11 |
| Callback probes and binding | 3 | 0 |

## Reboot comparison correction

The Linux launcher selected the reboot helper without setting the
tree marker that the guest used for the 90-second lease. The guest
therefore advertised 12 seconds. Earlier results reporting matching
90-second leases are withdrawn. The guest now selects the lease
directly from the helper's presence and the verifier checks every
sampled lease in both RPC traces. Rechecking all 11 old pairs for
`6965bbf6` rejected each Linux capture at 12 seconds. On the first
REBT4c run for `60004cd3`, Linux returned success on a new OPEN
where the driver expected GRACE. That 12-second run remains failed.

With the corrected fixture, every sampled lease on both sides of
all 11 reboot comparisons was 90 seconds. All passed, including
REBT2c, REBT3c and REBT4c with 1,000 clients and REBT5 with 42 late
reclaims. This verifies service restart on intact guest filesystems.
The independent storage crash checks exercise different failure modes.

## XDR errors

On `60004cd3`, the [XDR profile](suite.md#protocol-errors-and-replay)
passed COMP5, CSESS19 and EID3 against Linux and in a separate
Linux control. Both returned OP_ILLEGAL with NFS4ERR_OP_ILLEGAL for
0, 1, 2, 76 and OP_ILLEGAL. Both rejected two RDMA entries in each
channel and two implementation IDs with NFS4ERR_BADXDR. The verifier
rejected eight altered copies covering opcode, response operation,
array length, owner, either nested result status, the operation in a
printed result and the traffic flag.

## Special files on two exports

Release SHA-256 `60004cd398aa84d7fe12115a1ccaf26efb4be848a2d45d5d6fe85d57a2db2443`.
The previous `6965bbf6` passed RNM1a but returned NOTSUPP on
RNM1f and RNM1s. Linux passed all three. The new binary passed
all three [special-file cases](suite.md#creating-and-renaming-special-files)
and their guest filesystem checks. The Linux versus Linux control
passed. A separate replay rejected eight altered captures covering
the guest modes, FIFO type, rename destination, symlink content and
attribute mask, and missing retention flag.

Both guests observed a 0777 symlink to `/etc/X11` and a 0755 FIFO and
socket. Linux reported applying MODE to the symlink. GlideNFS returned
an empty attribute set for that operation, since the requested 0755
was not applied. See the [CREATE rule](protocol.md#create-and-special-inodes).
The [Kerberos check](kerberos.md) also passed with a FIFO on one export
and a socket on the other at the same path. Both signed CREATE requests
returned identical NFS results on retry. The original binary failed
this check at CREATE with status 10004.

Each [storage cut](linux/persistent.md#nfs-acknowledgement-cuts)
used verifier `9e0dfd7901dbc994518e82c869879550c0d7984c1e479d6d034ddeba50e784fd`,
[GlideFS c985c3f3](#storage-rerun-with-glidefs-c985c3f3), local MinIO
with the conditional-delete adapter and `GLIDENFS_STORAGE_VM=1`.
Linux and GlideNFS each recovered both acknowledged creations.
Rechecking the recorded hashes and running
`debugfs -R 'stat /d000/special' replay.img` on each image confirmed
the requested types, 0666 permissions, UID and GID 1000, zero size
and one link. All four runs retained the GlideFS cache disk and WAL.

`mise run check` passed 128 server tests, 47 verifier tests and one
documentation test. Five server and 15 verifier tests are separate.
`mise run verify` passed, including both two-kernel mounted profiles.
The extended, tree, error, session error, XDR and special cases gave
151 paired passes on this build. The [two-restart model](restart.md#recovery-state-exploration)
also passed all 576 histories with release optimizations. No throughput
or tail-latency claim carries over from the earlier build.

### Live bounds and replay on `60004cd3`

Both [32,768-file runs](restart.md#descriptor-churn) completed LOOKUP
and PUTFH for every file. Sampled server descriptor counts peaked at
524 in ephemeral mode and 526 with recovery enabled. The recovery
case also passed restart after eviction, reclaim, lock handoff and
saved handle checks. Sampling cannot establish the absolute peak.

All eight additional live tests below passed on loopback, including
Linux client slot recall and clean unmount. The admission test kept
512 connections responsive, refused two and transferred one place
after a disconnect. The replay test filled and replayed 933 slots
byte for byte with a separate neighbor still making progress.
These limits cover the tested resources. They leave CPU and memory
containment under sustained load open.

```sh
ulimit -Sn 4096
export CANDIDATE="$PWD/target/release/glidenfs" TMPDIR=/dev/shm
cargo test --locked --release -p glidenfs-verify --bin glidenfs-verify -- \
    --ignored --nocapture --test-threads=1 fixture::load:: fixture::backchannel::
```

## Concurrent COMMIT followed by storage loss

GlideNFS release SHA-256
`6965bbf6ddf7862837802c1257e0618f0d90147f43cfd6621b7f69b346818fcc`.
The [group-commit fixture](linux/persistent.md#shared-volume-recovery)
used verifier `823b9bbfb4ca41c7b90134681a28c0d22b3cd77cb1ad3af8a84941d4bc64c331`
and [GlideFS c985c3f3](#storage-rerun-with-glidefs-c985c3f3). It ran
with `GLIDENFS_STORAGE_VM=1`, `GLIDENFS_TRACE_COMMIT=1`, a retained
cache disk, local MinIO and the conditional-delete adapter.

The clients submitted 16 disjoint writes, confirmed all were UNSTABLE,
then issued 16 whole-file COMMITs. Storage was killed after the replies
with all files still open. In both runs the verifier recovered all
16 blocks and checked the entire 1 MiB image and directory contents.

| Server | Successful ext4 file syncs in run 1 | Run 2 | Recovered files |
| --- | ---: | ---: | --- |
| Linux nfsd | 16 | 16 | Both matched |
| GlideNFS `6965bbf6` | 1 | 1 | Both matched |

Trace buffers were complete. Both servers returned the original
verifier on each COMMIT. This counts ext4 calls, which can include
cheap checks when the file is clean. It does not imply 16× throughput.
The earlier `a4165583` build used 16 calls and passed recovery on
the first fixture version (`e87a6df3`), which saved RPC captures as
requests ran. The revised fixture writes its in-memory captures to
disk only after the storage cut.

The new build allows a caller that arrives during the active flush to
wait for its outcome when no newer write or inode change intervened.
A deterministic test on the previous code showed that the waiter
instead took the next writer's batch. The tests now include the
failed-flush case and an intervening hard link. `mise run check`
passed 127 server, 46 verifier and one documentation test. Five server
and 15 verifier tests are separate. AUTH_SYS and krb5i wire loss
and both mounted [unstable-write retries](restart.md#loss-of-uncommitted-writes)
passed. The paired delayed-error test failed on Linux. GlideNFS
returned IO in both cases and Linux returned the old verifier.

### Protocol checks on `6965bbf6`

`mise run verify` passed the scripted wire, isolation, mounted and
extended upstream profiles. The wire comparison validated 87 pairs
and 20 replays. Only two replies were byte-identical. The isolation
test rejected foreign sessions, handles and state IDs in both
directions. Two Linux client kernels completed all 11 steps on each
server with normal caching and again with forced revalidation.

Combining the 113 extended cases with the tree, errors, session
errors, lease, 11 separate reboot, callback and binding runs gave
164 individual GlideNFS passes. Both servers passed 161 upstream
tables, but the 11 reboot pairs used unequal leases. Only 150
paired passes remain after the [correction](#reboot-comparison-correction).
Linux failed
[CSESS20, CSESS21 and DSESS9001](suite.md#callback-probes-and-connection-binding).
These comparisons remain failed. [102 of 266 cases](suite.md#selection-and-gaps)
were outside this selection.

### First successful COMMIT

The [first-commit variant](linux/persistent.md#shared-volume-recovery)
requests storage death as soon as a worker validates a successful
whole-file COMMIT. The first two candidate runs used verifier
`79b9e8d8147cc9ed9d04b3f33fea544ab3a505c279ed413522d6086463f16b9c`.
Both passed. The controller sent the crash request 6.062 and 6.172 µs
after the first validated success, with two and one successes observed
respectively. Linux had a later I/O error in one run and a socket error
in the other. The original driver stopped before observing those disks.

Verifier `5f3e0ff0e6846153bb16c446b838fec6cc530ec5e13915acf2db11eba10c01f4`
keeps later failures and checks the recovered image in either case.
Both Linux images matched. In one run 12 later COMMITs returned IO
and the ext4 trace recorded 12 failed syncs. In the other, 12 calls
hit socket errors and the trace had eight starts and four completions.
Both comparisons failed. Storage was deliberately removed while other
requests were outstanding. This does not show a Linux durability defect.

GlideNFS passed both of those runs. The request went to the controller
pipe 4.689 and 5.460 µs after the first validated reply. Only one success
had been observed in each case. Both had one successful ext4 sync, all
16 COMMIT replies eventually succeeded and both recovered files matched.
These intervals measure the request handoff, not the time of SIGKILL.

The [offline decoder](commit_capture.py) independently reconstructed
all six GlideNFS images from 96 captures. The bytes and SHA-256 matched
in each case. On a copy in memory it rejected changes to the verifier,
payload and write offset, a truncated record, appended bytes and a
different writer's capture substituted for writer zero.

A separate Rust test holds the production sync lock, starts four
followers and checks that none completes within 100 ms. It then
induces a real fsync error and requires all four to receive IO.
In an isolated copy, returning success immediately for an in-flight
flush caused the test to fail on the premature success. This exercises
the error path without relying on VM cut timing.

The [reordering test](../crates/glidenfs/src/volume/writeback/tests.rs)
uses the production detach, completion and admission paths. It checks
60 orders of a second write, a hard link and another COMMIT's arrival
around detach and completion. In 15 more runs another caller flushes
the second batch and a third write arrives before the waiter proceeds.
An independent count of completed mutations determines which arrivals
the first flush can cover. Ignoring inode changes failed this test. A
second deliberate change missed pending writes during an active sync.
The original 60 orders missed that change. An overtaking caller exposed
it because the waiter then took the third batch unnecessarily. All 75
passed on the unchanged production path. This bounds event ordering
at the lock boundaries and leaves kernel scheduling unconstrained.
The 12 writeback tests also passed with release optimizations.

### Signed client recovery and shared-file load

The signed two-VM crash passed with the same `6965bbf6` release and
GlideFS build. Storage SIGKILL was sent by 0.277 ms after observing the
client's fsync acknowledgment. The NFS VM was reaped at 87.798 ms,
storage became ready at 4.033 s and the NFS service at 4.957 s.
The held write and conflict passed at 5.078 s. Three writes and two
flushes covered the marker at byte 9,438,226. The entire image and
handed-off file matched after clean drain and fresh-cache restart.

The GlideFS tree used here matches merge `f5dae86a` of
[GlideFS #367](https://github.com/beyondoss/glidefs/pull/367).
Both servers passed all ten individual cuts after CREATE, FILE_SYNC,
COMMIT, RENAME and REMOVE with and without pre-drain. Both also passed
the mounted cut with two Linux clients. An initial mounted attempt
stopped before exercising either server because the verifier had been
copied without its sibling `mount-probe`. The rerun used the same
verifier hash with the helper present. Running `sha256sum --check hashes`
in all 22 stores verified the 106 recorded digests.

The [two-writer SQLite test](README.md#competing-batches-and-storage-death)
passed with `GLIDENFS_STORAGE_VM=1` on both servers. Each recovered
the seed transaction and all 32 competing transactions. In both
ledgers B completed its whole batch before A. This demonstrates
serialization for that schedule with rollback journals and FULL
sync. The test kills storage after both batches acknowledge success.
It leaves writer death inside a transaction and other schedules open.

The [Kerberos client](kerberos.md) passed the two-grant check,
including cross-export denials, reconnect replay and live revocation.
Signed restart, grace expiry, repeated restart, independent grace
during an enrollment failure and cold namespace lookup also passed.
The tests used the same OS identity for filesystem access.

Three more untraced `after-load` runs used the same schedule, verifier
and backing as the [earlier comparison](#concurrent-commit-on-one-glidefs-file).
All six server trials completed 128
cycles and passed the storage checks. The second pair missed the
tail-latency target. Only 17 GlideNFS cycles finished inside the window.
The host was shared with other tests.

| Trial | GlideNFS p50 / p95 / p99 ms | In window | Linux p50 / p95 / p99 ms | In window |
| --- | ---: | ---: | ---: | ---: |
| 1 | 34.05 / 48.35 / 76.44 | 126 | 103.86 / 194.20 / 244.67 | 119 |
| 2 | 2676.53 / 2930.33 / 2978.57 | 17 | 96.66 / 1289.63 / 2205.69 | 96 |
| 3 | 70.53 / 111.82 / 129.18 | 120 | 93.96 / 146.00 / 176.56 | 121 |

A separate traced `after-load` pair passed recovery with 46 ext4 file
sync calls on GlideNFS and 144 on Linux. The timing runs above used
AUTH_SYS. The Kerberos recovery run establishes no performance comparison.

### Local multiplexing with recovery enabled

These 210-second [loopback runs](README.md#local-multiplexing-exercise)
used host ext4, AUTH_SYS and a separate listener per volume. Each
build completed all 188,160 cycles with no failed or unissued work.
All backing images, final recovery snapshots and shutdowns passed.
Late cycles completed after the measurement window. CPU seconds
include setup. The builds ran at different times on a busy host.

```sh
ulimit -Sn 4096
"$v" load "$bin" 64 4 640 2100 --recovery
"$v" load "$bin" 256 256 256 210 --recovery
```

| Build | Sessions / volumes | Scheduled p50 / p95 / p99 ms | Late | CPU s | Peak KiB | Shutdown ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a4165583` | 64 / 4 | 6.21 / 18.65 / 108.55 | 34 | 39.47 | 9,824 | 548 |
| `6965bbf6` | 64 / 4 | 10.02 / 880.94 / 1438.57 | 30 | 35.55 | 9,788 | 483 |
| `a4165583` | 256 / 256 | 62.67 / 1255.43 / 2268.39 | 0 | 20.06 | 32,804 | 334 |
| `6965bbf6` | 256 / 256 | 13.06 / 366.88 / 809.20 | 6 | 18.65 | 32,828 | 717 |

Verifier hashes were `4c0e00e6fcf0f970d1b7a80032786a8d7a9c174e5d3e38b6be06ec3dcf7e2196`
and `823b9bbf` respectively. The 64-session run on `6965bbf6` had
1,338.57 ms p99 between scheduled arrival and dispatch and 304.75 ms
p99 after dispatch. At 256 sessions those figures were 0.08 and
807.61 ms. Percentiles cannot be added. These runs do not isolate a
code change or compare servers on persistent GlideFS.

### Local unequal load

The [ten 25-second runs](README.md#unequal-load) used `6965bbf6`,
verifier `5f3e0ff0`, tmpfs and no recovery state. Trial order runs
left to right. The second and fourth trials increased only volume
zero's scheduled rate. Each column shows neighbor p99 followed by
the worst individual neighbor p99, in milliseconds. These use
nearest ranks from scheduled arrival through completion.

| Sessions / volumes | Control | Increased | Control | Increased | Control |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 0.660 / 0.685 | 0.774 / 0.888 | 0.656 / 0.699 | 0.465 / 0.472 | 0.650 / 0.651 |
| 256 / 256 | 0.629 / 5.054 | 0.622 / 2.777 | 0.628 / 2.301 | 0.582 / 1.991 | 0.633 / 3.378 |

Volume zero went from 160 to 10,240 cycles/s at 64 sessions and
from 4 to 2,048 at 256. All 814,200 cycles completed. Eight on
volume zero finished late, four in each increased 64-session trial.
All 187,500 neighbor cycles finished inside the window. Jain's index
rounded to 1.000000 throughout. Each individual neighbor at 256
sessions had only 100 observations per trial. This workload did
not establish saturation or isolation under persistent storage stalls.

## Concurrent COMMIT on one GlideFS file

Release builds with Kerberos compiled in, exercised here with AUTH_SYS.
The verifier and storage binaries stayed fixed.

| Build | SHA-256 |
| --- | --- |
| Exclusive lock through COMMIT | `2f6c58b16d246071cddc59723768dfc601a34f7e662388d12b0bcfd5c3806b70` |
| Allow new UNSTABLE writes during COMMIT | `40fd8634015592d69891abf5e7a8af8d26db8d7bd7d860c76fc2f7e2632d1501` |
| Also share completed flushes | `a4165583086ea397b62d193a3fcee28451adbb06d015c56e964b1b1f09d74541` |
| Verifier with per-operation measurements | `38bd4429fa1acdb185988c8dd7e0d8afb96559e4259814f6f8330b0b9e813823` |
| GlideFS c985c3f3 | `2885cf718f547d6ac19d940eca3f06c6cd30075111263d189fe8e793338444f2` |

Run the [shared-volume recovery](linux/persistent.md#shared-volume-recovery)
`after-load` profile with `GLIDENFS_STORAGE_VM=1`, the local MinIO
adapter and the holder API. Each trial runs Linux first, then GlideNFS.
Each side schedules 128 cycles over two seconds across 16 sessions,
one file and one volume. The WRITE and COMMIT columns are mean client
times per call in ms. The cycle columns include queueing from scheduled
arrival. In-window counts exclude completions during drain.

| Build in trial order | WRITE | COMMIT | Cycle p50 / p95 / p99 ms | In window | Paired Linux p99 ms | Linux in window |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Allow writes | 0.47 | 265.13 | 351.88 / 1010.27 / 1047.33 | 87 | 163.19 | 127 |
| Exclusive | 77.54 | 82.64 | 189.80 / 305.46 / 344.82 | 127 | 98.97 | 126 |
| Exclusive | 47.58 | 58.75 | 111.50 / 178.17 / 185.42 | 124 | 126.57 | 126 |
| Allow writes | 0.47 | 278.47 | 522.09 / 946.75 / 969.91 | 85 | 134.25 | 126 |
| Allow writes | 0.15 | 298.29 | 688.01 / 1116.33 / 1147.10 | 78 | 100.66 | 125 |
| Exclusive | 106.50 | 112.85 | 257.58 / 343.50 / 377.74 | 111 | 154.95 | 123 |
| Share flushes | 0.38 | 37.85 | 34.19 / 108.34 / 139.73 | 125 | 60.09 | 126 |
| Share flushes | 2.82 | 93.72 | 97.19 / 192.02 / 212.18 | 126 | 909.62 | 87 |
| Share flushes | 5.42 | 76.93 | 88.22 / 186.87 / 253.44 | 126 | 647.01 | 102 |

Releasing the pending-write lock alone made p99 worse in all three
trials. A waiting COMMIT could take the next writer's batch
even after its own had been flushed. The last build checks which
batch it observed, waits for the previous flush to finish and checks
for errors before sharing that result. The three follow-up runs had
lower median p99 than either earlier build. They ran later on a
shared host with substantial I/O pressure. Linux p99 varied by over
15× in those three trials. This cannot establish comparative speed.

`mise run check` passed 124 server tests, 46 verifier tests and one
documentation test. Five server tests and 15 verifier tests require
separate execution. The new regression checks cover two independent
descriptors during COMMIT, successful sharing without consuming later
writes and a failed flush fencing all queued durability promises.
Both [wire loss tests](restart.md#loss-of-uncommitted-writes) and
the Linux held and dropped COMMIT tests passed on `a4165583`.

All nine untraced pairs completed every cycle and passed the storage
and recovered-image checks. The [traced runs](linux/persistent.md#shared-volume-recovery)
used verifier `4c0e00e6fcf0f970d1b7a80032786a8d7a9c174e5d3e38b6be06ec3dcf7e2196`.
Host syscall tracing was unavailable. The first guest version tried to
read the trace during seed validation and correctly rejected an empty
trace. The corrected version uses a separate signal after storage death.
Linux entered and exited ext4 file sync 144 times in each of four runs,
including warmup. Both earlier GlideNFS builds also had 144 calls each.
With flush sharing, GlideNFS had 94 and 98 calls for the same 144
COMMITs. All traces were complete, all syncs returned success and
all recovered files matched. Counts do not measure physical writes.

The same `a4165583` binary passed `mise run verify`, including 113
upstream cases per side, and both delayed writeback cases. Linux again
returned success with the old verifier despite stale bytes on disk.
That comparison failed. In the signed two-VM cut, storage SIGKILL
was sent by 3.823 ms and the NFS VM was reaped at 173 ms. Storage
became ready at 6.189 s, NFS at 8.426 s and both clients recovered
with lock exclusion at 8.753 s. The seed objects were unchanged.
Three writes and two flushes covered the saved marker at byte
9,441,298. The complete image matched after drain and fresh restart.

## Signed recovery and independent exports

GlideNFS SHA-256
`2f6c58b16d246071cddc59723768dfc601a34f7e662388d12b0bcfd5c3806b70`.
The release build includes the Kerberos feature. The listener is
still an experimental fixture. `mise run check` passed 121 server
tests, 46 verifier tests and one documentation test. The command
skipped five server and 15 verifier tests marked for explicit execution.

* `mise run verify` passed 87 pairs of wire exchanges, 20 replay checks,
  two-export isolation, both mounted profiles and the extended set of
  113 upstream cases per server. Two of the 87 raw RPC pairs were
  byte-identical. The [comparison](README.md) checks the meaning of
  values specific to each server separately.
* All 164 selected [pynfs cases](suite.md) passed individually on
  GlideNFS. Of these, 161 passed on Linux too. CSESS20, CSESS21 and
  DSESS9001 still failed on Linux. The remaining 102 of 266 are
  classified outside these runs. The 11 reboot comparisons used
  unequal leases and do not qualify as matched runs. See the
  [correction](#reboot-comparison-correction). In a 12-second reference
  run Linux granted an OPEN where REBT4c expected GRACE. An edit to
  the live shell driver interrupted comparison after some captures.
  The five lease cases were checked again with `suite compare-lease`
  on both complete captures. The reboot cases used fresh runs.
* [Signed RPCs](kerberos.md) passed distinct grants on two exports,
  refusal of the wrong principal, integrity, replay and live revocation.
  The signed upgrade from `de13cccd`, namespace, failure and expiry
  profiles passed. Two Linux clients remained mounted through a server
  process kill with a shared machine grant. Recovery took 138 ms in
  this local run. Both kernel traces passed.
* [Concurrent enrollment](restart.md) passed with AUTH_SYS and krb5i.
  Identical NFS client identities on two exports had independent grace
  periods. A forced staging failure stopped new writes on one export
  while the neighbor acquired a lock and completed a FILE_SYNC write.
  A second crash preserved the different reclaim decisions. This tests
  one metadata failure on local ext4.
* The [two-restart model](restart.md#recovery-state-exploration) passed
  576 histories. In separate source copies, it rejected four changes
  individually. These omitted persistence on timeout, preserved retired
  records, granted reclaim to participants or omitted participants from
  the grace wait. The unmodified source passed again.
* Admission passed with 512 connections, two refusals and a successful
  transfer. Replay pressure tests passed, including 933 full payload
  retries alongside a neighbor. READDIR pagination, anonymous I/O
  progress, backchannel and both slot recall tests passed. The
  [delayed writeback](#delayed-writeback) pair failed again. GlideNFS
  returned IO before and after early CLOSE. Linux returned success with
  the original verifier despite the old data on disk.

### Linux retransmission across restart

The [local loss tests](restart.md#loss-of-uncommitted-writes) passed
with this release. The wire client passed with both AUTH_SYS and
krb5i, including a second restart after the stable retry. The mounted
AUTH_SYS client used Linux 6.12.74 and probe SHA-256
`76f77a158fa5109bb0a5875f02060caf77b47fed20a5175b4b888737bb49ac7b`.
Both the held and dropped COMMIT runs passed at the default `timeo=600`.
Linux received BADSESSION, reclaimed the open and lock, received the
new verifier, resent both 64 KiB blocks and committed them during the
original fsync. The host verified the original inode and all 128 KiB
after first restoring its stable 18-byte contents during the outage.

Two early disconnect attempts timed out at 125 s and 45 s. The
explicit socket shutdown and reconnect test passed at `timeo=15` and
then at the default. In the latter run the last original WRITE
completed at 0.834 s on the guest clock, TCP_CLOSE_WAIT at 62.462 s,
BADSESSION at 62.467 s and final COMMIT at 62.714 s. Most elapsed time
preceded the observed TCP transition. This covers the QEMU forwarding
path and simulated loss on local ext4.

### Local registration and steady work

The four [load commands](README.md#local-multiplexing-exercise) used release verifier
`36d41fdf287e8730b0bbc2831d84d8a7e33d09518c0430f60d320cf9e5d8cdf2`.
Six trials per configuration alternated the order of the two modes.
Each scheduled one cycle per session per second for four seconds.
All 15,360 measured cycles completed. File comparison and teardown
passed, including the recovery snapshot checks. Setup includes the
verified warmup and excludes key creation and TCP connection time.

| Sessions / volumes | Recovery | Setup ms | Scheduled p50 / p95 / p99 ms | p99 range ms | Late cycles | Server CPU s | Max peak KiB | End FDs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | off | 253.6 | 5.6 / 141.4 / 186.1 | 10–1,944 | 2 | 0.145 | 9,896 | 23 |
| 64 / 4 | on | 999.1 | 4.7 / 42.7 / 78.3 | 12–4,730 | 92 | 0.205 | 9,964 | 27 |
| 256 / 256 | off | 524.1 | 98.8 / 479.2 / 619.8 | 18–1,371 | 415 | 0.620 | 32,504 | 1,283 |
| 256 / 256 | on | 456.2 | 8.5 / 24.1 / 104.6 | 18–976 | 110 | 0.775 | 32,776 | 1,539 |

Values are medians across trials except the p99 range, total cycles
finishing after the window and maximum peak memory. The shared host
had sustained I/O pressure. Variation exceeds the apparent differences.
These short AUTH_SYS trials on local ext4 cannot establish the effect
of recovery on throughput or compare performance with nfsd.

### Kerberos clients through simultaneous VM loss

This [signed storage run](kerberos.md#signed-recovery-after-loss-of-both-vms)
used the development GlideFS build `fcaaa726d1d7b132945c03145dac20693203c110`
with binary SHA-256
`b71b5bc1fee7be6757cdacb1e9b9d8ebc1c3d11772ba08ed618345bd6cdcb08c`,
local MinIO and the test conditional-delete adapter. It used one
export and retained the GlideFS cache disk. The independent handoff
test found a resize failure on this storage revision. This run involved
no live resize or daemon handoff.

| Event | Seconds after observing the client's sync acknowledgment |
| --- | ---: |
| SIGKILL sent to storage VM | 0.000191 |
| NFS VM reaped | 0.089 |
| GlideFS ready after replay | 4.148 |
| Replacement NFS service ready | 5.328 |
| Held write synced and conflict reconfirmed | 5.458 |

All seed objects were unchanged at the cut. The saved cache contained
the prefix and appended marker before replay. Three writes covered the
marker with two flushes and no FUA. On a new boot the guest checked
the unclean ext4 filesystem, key, two eligible records and marker
before serving requests. Both Linux kernels passed the reclaim trace
checks. The final file and entire 64 MiB image matched after clean
drain and another restart with a fresh cache. The clean drain matters.
This cannot establish object-only recovery immediately after a crash.

An earlier attempt rejected the signed guest configuration at startup.
After adding the restricted guest listener the first end-to-end attempt
recovered both clients, then failed the read-only filesystem check on
a future superblock timestamp. The same image passed on recheck.
The timings above come from a new run with the bounded clock wait.

### Storage rerun with GlideFS c985c3f3

The same NFS binary ran with GlideFS
`c985c3f3f9089d2e68a9db56adef4692581a5d41`, binary SHA-256
`2885cf718f547d6ac19d940eca3f06c6cd30075111263d189fe8e793338444f2`,
the retained cache disk, local MinIO and the same adapter. With both
Kerberos clients still mounted, storage SIGKILL was sent 0.237 ms
after the observed sync acknowledgment. The NFS VM was reaped at
96.456 ms. Storage was ready at 4.255 s, NFS at 6.127 s and the
held write and second lock conflict passed at 6.331 s. Seed objects
were unchanged at the cut. Three writes, two flushes and zero FUA
covered the saved marker at byte 8,914,962. The complete 64 MiB image
and final file matched after replay, clean drain and fresh-cache restart.

Both servers passed the [storage cuts](linux/persistent.md) after
CREATE, FILE_SYNC, COMMIT, RENAME and REMOVE with and without an
initial drain. Both passed the mounted cut. The two-client SQLite
recovery workload passed on each server with and without the stale
PID fixture. Both stale PID runs confirmed the unrelated process
remained alive through recovery.

The first 16-session `after-load` trial failed **before the cut**.
Linux completed 70/128 cycles with 58 unissued. GlideNFS completed 11,
had 10 socket errors (OS error 11) and left 107 unissued. All 16 Linux
sessions and the other six GlideNFS sessions hit the drain deadline.
Setup and warmup already took 3.07 s and 12.02 s respectively.
An unchanged repeat took 0.154 s and 0.166 s for setup. Both completed
128/128 and passed the crash and image checks. Linux completed 127
in the two-second window and GlideNFS 109. The host was under heavy
I/O pressure. The cause of the original failure remains unproven.

## Restart behavior and registration cost

GlideNFS SHA-256
`9eba169882db6f5c15c27f756fa6803245d64f3e90ff5f93df6e0f993f62db13`.
The earlier loopback-only signed listener passed all 164 selectable
[pynfs cases](suite.md) individually. Linux passed 161. CSESS20,
CSESS21 and DSESS9001 still failed on Linux. Of 266 pinned cases,
102 remain outside these profiles. Selection count does not measure
RFC completeness.

Both servers passed all 11 reboot cases, including 1,000 file holders,
a second reboot during grace and 42 late reclaims. In REBT5 a poll
thread closed its old socket during the 85-second wait. Both clients
reported PASS but the first comparison rejected the interleaved log.
The corrected verifier accepted the unchanged capture and a new paired
run. With the earlier `432b6ce1` build, Linux failed REBT4c by granting
an ordinary OPEN when the test expected GRACE. Expiry during the shorter
Linux grace period is possible. The captured timing cannot establish it.

The V1 to V2 upgrade, enrollment failure tests and real grace expiry
passed in both authentication modes. Before reserving recovery state
ahead of a destructive OPEN, `432b6ce1` returned IO but truncated the
existing file or created the new name. The new ordering preserved both.
On storage revision `fcaaa726`, all 24 paired crash observations passed
across the four cut profiles. Both SQLite recovery runs passed on
Linux and GlideNFS, with and without the unrelated live PID hint.

Six alternating-order trials per executable, 64 clients per trial,
local ext4, AUTH_SYS. Values in milliseconds use pooled nearest ranks
from [the enrollment probe](restart.md). The first three columns time
RECLAIM_COMPLETE plus the first OPEN. These are two earlier binaries.

| Build | p50 | p95 | p99 | Repeat OPEN p50 |
| --- | ---: | ---: | ---: | ---: |
| `de13cccd` | 10.787 | 11.904 | 15.575 | 0.101 |
| `432b6ce1` | 21.893 | 25.833 | 28.800 | 0.120 |

Trial medians ranged from 1.525 to 11.398 ms and 10.579 to 23.492 ms
respectively. A separately instrumented copy timed 384 snapshot updates.
Median file sync, rename and directory sync took 4.372, 0.066 and
5.081 ms. The new client incurs two durable publications. The shared
host results motivate optimizing this cost but give no production
latency bound.

## Directory permissions on restart

Development binary SHA-256
`de13cccdb8508152411001bad6f78cd01a1ba9e0c6eb1927cbc0c57450ff2156`.
An ephemeral CREATE with mode 0600 previously published a directory
the service could not traverse. The regression now checks that CREATE
leaves the name absent and SETATTR to 0300 preserves the old directory
and change attribute. Both modes require owner read and search rights
on directories. This is a fixture limitation. `mise run check` passed
111 server tests, 39 verifier tests and one documentation test.
The 128-level restart and 32,768-file churn checks passed in both
modes with the same sampled descriptor maxima as the build below.
The [deep test](restart.md) reproduced DELAY at OPEN number five on
`cadb331c` in ephemeral mode. On this build, both modes served eight
client IDs with one read/write descriptor, refused a foreign state ID
and released the descriptor on the last CLOSE. The separate live-lock
restart also passed.
`mise run verify` passed 87 wire pairs, 20 replay checks, two-export
isolation, both mount profiles and 113 upstream tests per server.
ENOENT took 1 ms on both with forced revalidation, and 29,707 ms
on Linux and 29,812 ms on GlideNFS with normal caching.

The same executable passed the tree (16), errors (9), session errors
(7) and reboot (1) profiles alongside Linux. The reboot drivers took
18.48 s on Linux and 95.42 s on GlideNFS including the grace waits.
GlideNFS passed the individual CSESS20, CSESS21 and DSESS9001 checks.
Both paired commands failed due to the [Linux differences](suite.md).
Both servers also passed all five lease cases. Across those 154 cases,
GlideNFS passed 154 and the paired comparison passed 151.

The [expanded reboot profile](suite.md) then reran REBT1 and added eight
cases on the same server binary. Linux passed all nine. GlideNFS passed
REBT1 only. In REBT2a/b, 3a/b and 4a/b, it accepted an ordinary OPEN
after the last prior file holder completed recovery. Linux waited for
one more client that had held no files. In REBT5 GlideNFS reclaimed 20
of 42 files before returning NO_GRACE. Linux accepted all 42. In REBT2c,
the extra session and 255 file holders filled the session table, and
CREATE_SESSION failed with NOSPC before the candidate restart. The first
Linux 2c recording had an incomplete serial marker and was rejected.
The repeat captured all 1,000 reclaims and a complete restart witness.
REBT3c and 4c remain untested. This brings the distinct attempted cases
to 162 of 266, including failures.

### Persistent recovery on this server build

In the [v0.10.2 ownership comparison](linux/persistent.md#rechecking-the-glidefs-ownership-change),
unmodified GlideFS `0a9a63aa` (debug SHA-256
`867872473ccdc3cd7c072d360fa8c882bfe50f5eb78d8c0fd0d2a11b2aaf0d48`)
withheld the export behind both NFS servers when a live unrelated PID
was placed in the primary lockfile. The WAL hash was unchanged in
each run. This reproduces a mechanism. The original incident did not
capture what process held that PID.

With [GlideFS #367](https://github.com/beyondoss/glidefs/pull/367)
at `962e820d` (debug SHA-256
`8de4c3385a50fa3a843e9cd55ffa27a12f136b53876cc6ea8d219f5c47c6ad6c`),
both NFS servers passed ordinary and injected storage loss. Each
offline SQLite check matched the exact 33-transaction history, integrity
and both seed files. Both injected processes survived recovery and
the WAL digests matched across injection. All four cases retained the
cache disk and used the local MinIO conditional DELETE adapter.
GlideFS passed 90 focused storage tests, 12 decision tests and 1,813
Verus checks. Forcing cold refusal with both locks acquired failed
the new progress postcondition and live PID regression. The earlier
open-result proof took contention as an input and could not catch that
mistake. The new decision assumes accurate kernel and inode observations.

On the [two-writer workload](README.md#competing-batches-and-storage-death),
the original ownership patch (`5efa6812`) passed the injected stale-PID
case with Linux and GlideNFS. Each guest observed the unrelated process
live after export recovery. The WAL hashes before and after injecting its
PID matched on both sides. An intermediate build (`362985ae`) with
exclusive cache opens passed an unmodified storage cut on both servers.
These tests used a debug storage daemon, local MinIO and the test-only
conditional DELETE adapter. The failed live-writer takeover under normal
caching [remains separate](#sqlite-writer-crash).

The [revised storage build](linux/persistent.md#rechecking-the-glidefs-ownership-change)
has SHA-256
`f29e7d132d365aaecde75a4312390968128b17f134c6b0b268b707965bb2aacc`.
The tracked sibling diff against `457387d7` had SHA-256
`f758bffb9c4644dc71b55edb15bfa92fb24a4280a73df39609c0a12309ff0574`.
Linux and GlideNFS each completed a fresh unmodified storage cut
and a second cut with PID reuse injected. In all four runs the offline
checks matched 17 receipts from A, 16 from B and both seed files.
Both injected runs retained the same WAL digest across injection and
observed the unrelated process alive after recovery. The test retained
the GlideFS cache disk. This does not prove object-only
recovery, multi-host handoff or mixed-version upgrades.

On that same storage build, both servers also passed the cuts after
mount and load, then at CREATE, FILE_SYNC, COMMIT, RENAME and REMOVE
in each of the default and pre-drained profiles. All 24 recovery
verdicts passed both the operation and independent storage checks.

The new assertion that purge preserves outstanding references failed
on the previous GlideFS model. The revised `detach_handoff` module
passed 22 Verus checks. Enabling `mut_c2_purge_keeps_strand` caused
three proof failures including that assertion. The model does not
verify Linux locking, persistence or daemon code outside those decisions.
The same source passed 90 focused storage tests and 10 decision tests.
The router tests require a refused purge while a cache is held, a
successful retry after release, and a blocked create while a live
purge is between local and remote deletion. Cancelling that sweep
released the name and allowed a second purge and a fresh create.

## Sharing OPEN descriptors and scanning deep trees

Development binary SHA-256
`7739fe91fd80782f5c7dbef623963bfe0a348d1019afb8a63a4ee6a195678903`.
No production acceptance area is complete.

`mise run check` passed 110 server tests, 39 verifier tests and one
documentation test. Four timing tests and 15 live tests run separately.
With four data slots, the old OPEN implementation delayed owner five.
The [regression test](../crates/glidenfs/src/volume/data.rs) now gives
eight owners distinct state while retaining one descriptor for the same
file and access mode. This does not increase the distinct-file budget.

The [deep restart test](restart.md) reproduced EMFILE before READY on
the prior recovery binary below. On this build both modes walked 128
levels with a limit of 32 descriptors. After SIGKILL, recovery accepted
the original leaf handle before any LOOKUP and ephemeral mode rejected
it as stale. Both repeat walks found the original inode. The two-export
[churn test](restart.md#descriptor-churn) passed all 32,768 handle checks
again with sampled maxima of 524 descriptors on tmpfs and 526 on ext4.
The ext4 run passed lock reclaim after the crash.

`mise run verify` passed 87 wire pairs, 20 replay checks, two-export
isolation, both mount profiles and 113 upstream cases on each server.
Two of the 87 RPC reply pairs matched byte for byte. Linux and GlideNFS
observed ENOENT after 1 and 0 ms with forced revalidation and 29,749
and 29,838 ms with normal caching.

### WAL ownership after a storage crash

One untraced [two-writer recovery](README.md#competing-batches-and-storage-death)
passed on Linux and this GlideNFS build. Both used the local MinIO
conditional DELETE adapter, a dedicated storage VM and patched GlideFS
debug build `5efa6812462d54a7177574ac9abf382df31db684d9bec10700edaece5552b8d7`
based on `457387d7`. The guest died after all 33 acknowledgements.
Recovery matched the full ledger, integrity check and both seed files.
Both clients and the server were alive at the cut. The offline check
reads the recovered copy after discarding those clients.

For a separate diagnostic, replayed copies of the [failed trial](#two-writer-recovery)
with its retained object store and pre-journal cache image SHA-256
`acd398763ec16eb5ecb64e9a96e9741a39ac81e6fdcbd2d16c70fd7798c25f8c`.
The post-journal WAL digest was identical across all four copies.

| Guest lockfile at replay | Original GlideFS `1b096277` | Patched GlideFS `5efa6812` |
| --- | --- | --- |
| Original PID hint | 33 receipts matched | 33 receipts matched |
| PID of unrelated live sleep process | WAL reported locked, export withheld | 33 receipts matched |

The controlled replay reproduced a false busy decision. The process
using that PID in the original failed run was never observed. The
replays cannot establish that the initial failure had the same cause.
The [PID injection](README.md#competing-batches-and-storage-death) is
available for new storage cuts. The first patch still needs exclusive
ownership across same-process reopen, purge and resize during handoff.
These results do not qualify a later patch or a mixed-version rollout.

## Descriptor eviction

Development binary SHA-256
`cadb331cc3f041692963580bd8af02535989dd13833b56d44744141457f3fc4f`.
**No production acceptance area is complete.** Results for earlier
binaries below do not transfer to this build.

`mise run check` passed 101 server tests, 37 verifier tests and one
documentation test. Four timing and 15 live tests are separate. The
[cache tests](../crates/glidenfs/src/volume/cache/tests.rs) force a
single resident slot. An initial implementation spent a name on a
failed lookup while an unstable write occupied that slot. The revised
implementation preserved the budget through three failures, drained
the write on COMMIT and admitted the retry. It also preserved SAVEFH,
resolved a cold parent and rejected CREATE before publication when
either budget was full.

The [churn test](restart.md#descriptor-churn) ran with two exports and
a 4,096-descriptor soft limit. Each run looked up 32,768 distinct files
and checked every saved handle against its backing inode. Both verified
that a renamed directory, its child and the surviving hard link were
absent from the descriptor table before reuse. Lock exclusion, change
attributes, FILE_SYNC and neighbor checks passed. Sampled maxima were
524 descriptors on tmpfs and 526 in ext4 recovery mode, on both passes.
These samples exclude short-lived peaks between inspections. The prior
build [exhausted the table](#multiplexing-and-descriptor-exhaustion).
After the second ext4 pass the driver killed the process with the lock
held. The replacement server reopened the moved alias and three sampled
walk handles, refused the overwritten victim and the foreign handle,
and returned the synced bytes with a changed write verifier. Reclaimed
state excluded the observer until LOCKU.

Separate [live checks](README.md#replay-capacity) passed paginated
READDIR and replay admission, exhaustion, neighbor access and reuse
with two and sixteen exports. The occupancy run filled 933 large slots
plus one control slot. It verified 933 exact replays after overwriting
the underlying data. RSS was 3,332 KiB at startup and 69,008 KiB at
the replay sample.

The four-export admission test filled 512 connections, observed two
refusals, transferred one free slot and checked that all 512 connections
responded. Shutdown took 986 ms. Under a blocked anonymous WRITE, a
second client opened, read and closed a different file in 657 µs.

`mise run verify` passed, including 87 wire pairs, 20 replay checks,
bidirectional isolation, both Linux cache profiles and 113 extended
pynfs tests. As before, two replies were byte-identical. ENOENT appeared
after 2 and 0 ms with forced revalidation and 29,637 and 28,931 ms with
normal caching (Linux and GlideNFS respectively). Both servers also
passed tree (16), errors (9) and session errors (7). The three individual
callback and binding assertions passed on GlideNFS. Their paired commands
failed with the same Linux differences recorded below. These six
profiles cover 148 of 266. The earlier five lease results are separate.
The signed two-export grant and revocation exercise passed. Ordinary
restart, namespace changes, edge cases and grace expiry passed in both
trusted and Kerberos wire profiles.

The separate lease (5) and [reboot (1)](suite.md) profiles also passed
on both servers with this binary. REBT1 restarted the services with
the disks and guest kernels intact and reclaimed OPEN using the old
handle. The verifier rejected eight altered reboot captures. Across
these profiles GlideNFS passed 154 distinct cases. Linux passed 151
with the three callback and binding differences described above.

### Local load after eviction

Use the [load verifier](README.md#local-multiplexing-exercise) on tmpfs with
`ulimit -Sn 4096` and the following arguments. These are balanced
210-second runs with six RPCs per cycle, one session per connection
and UNSTABLE writes. Latencies run from scheduled dispatch through
completion. Each count and percentile was recalculated from raw rows.

| Arguments to `load "$bin"` | Completed | Cycles/s | p50 / p95 / p99 (ms) | Worst export p99 (ms) | CPU s | Peak RSS KiB | End FDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `64 4 640 2100` | 134400 | 640 | 0.402 / 0.588 / 1.796 | 1.835 | 29.82 | 9772 | 23 |
| `256 256 256 210` | 53760 | 256 | 0.481 / 2.698 / 7.408 | 17.115 | 14.32 | 32264 | 1283 |

All scheduled cycles finished in-window and all backing checks passed.
Shutdown took 957 and 826 ms. There are only 210 samples per export
in the second run. The busy shared host, concurrent tests and differing
stalls prevent attributing a latency improvement to eviction. Neither
run measures persistent storage, saturation or parity with Linux nfsd.

### Two-writer recovery

The first [recovery run](README.md#competing-batches-and-storage-death)
on this build passed on Linux and failed on GlideNFS before the cut.
Client B's first COMMIT took 8.321 s and B began a second transaction.
A's first BEGIN IMMEDIATE reported SQLITE_BUSY after 11.209 s with
the same 10 s timeout. No post-crash claim follows from that trial.

A repeat with the other verification jobs stopped failed before the
cut on both servers. On Linux, A's fourth BEGIN IMMEDIATE reported
BUSY after 12.373 s. On GlideNFS A's first BEGIN IMMEDIATE reported
BUSY after 10.629 s. B had completed four commits and reached its fifth
transaction on GlideNFS. The shared host still had heavy I/O pressure.
These trials do not distinguish unfair retries, slow storage barriers,
client scheduling or server delay. They do establish that the current
workload can miss its deadline, even after the separate load run ends.

The [two-mount control](README.md#sqlite-across-two-mounts) without
persistent GlideFS passed all three caching profiles on both servers.
Both clients and the offline database scan agreed on 33 rows. Under
normal caching the ledger order on each was A's initial transaction,
all 16 of B's transactions, then
all 16 of A's remaining transactions. The longest BEGIN IMMEDIATE took
3.128 s on Linux and 3.264 s on GlideNFS. No profiled COMMIT exceeded
196 ms in those two controls. These are single observations. They
demonstrate serialization without proving a bound on how long another
client must wait.

In a [traced run](README.md#competing-batches-and-storage-death) with
GlideFS debug build `1b096277`, both servers reached the cut after 33
receipts. Linux recovered. The candidate's replacement storage guest
reported a locked GlideFS WAL and withheld the export. This failed
recovery without establishing whether any acknowledged data was lost.

Across the 16 competing transactions per writer, the candidate clients
recorded 128 and 117 lock refusals and spent 9.136 and 8.366 seconds
sleeping. The Linux clients recorded 67 and 15 refusals and slept
5.841 and 0.074 seconds. NBD flush reply intervals including setup
had medians of 13.0 and 11.0 ms and maxima of 686.5 and 26.9 ms
(GlideNFS and Linux respectively). Each capture ended with one request
unanswered. This one instrumented trial cannot explain the separate
timeouts or establish a performance difference.

## Before descriptor eviction

The development binary has SHA-256
`6c8230b8c6ed8aac4976f23983b9269712f979df0d01d6c70a965a3739c16f9f`.
**No production acceptance area is complete.** The default fixture still
trusts one OS identity. See [release criteria](../ARCHITECTURE.md#what-would-qualify-a-release)
and [protocol gaps](protocol.md). Results below belong to individual builds.

### Permission reporting

The new [ACCESS comparison](../crates/verify/src/wire/conformance.rs)
failed twice on `ab750964`. On a mode 0400 file, both servers returned
supported mask 45. Linux granted 1 (read), while GlideNFS granted 45
(read, modify, extend and execute). A separate probe with request bit
31 set returned INVAL on Linux and OK on GlideNFS. The earlier test
suite had passed without checking these cases.

After the change, `mise run check` passed with 96 server unit tests,
37 verifier tests and one documentation test. The ordinary task left
four timing experiments and 15 live tests ignored. See the
[permission model](../ARCHITECTURE.md#what-access-reports) for limits.

The live release comparison then matched Linux on all 25 ACCESS masks,
including zero, individual permissions, directory access and all six
bits at once. GETFH preserved the handle. The full request on a file
returned supported mask 45 and granted masks 1, 45 and 13 after changing
the same file to modes 0400, 0700 and 0600. Both servers returned INVAL
for bit 31. At 0400 an anonymous READ returned all 31 bytes and OPEN
for write returned ACCESS on both servers.

### Protocol and access control

`mise run verify` passed for this binary. It matched the 87 wire pairs
under the documented comparison rules, including 20 replay checks. Two
RPC replies were byte-identical. The two-export test rejected foreign
sessions, handles and state IDs in both directions. Linux clients first
observed ENOENT after 2 ms on nfsd and 1 ms on GlideNFS under forced
revalidation, versus 29,731 and 29,809 ms under normal caching.

The seven disjoint [pynfs runs](suite.md) produced 153 candidate passes
and 150 Linux passes. Both passed extended (113), tree (16), errors (9),
session errors (7) and lease (5). Both comparison commands for callbacks
and binding exited 1. The individual candidate captures passed CSESS20,
CSESS21 and DSESS9001. The Linux captures lacked the expected CB_NULL
calls and accepted an unassociated connection on DESTROY_SESSION.
The 113 remaining inventory cases have no result here.

The test realm exercised signed RPCs, two principal grants, both
cross-export denials, reconnect replay and revocation. The restart,
namespace, edges and actual grace-expiry checks passed with both the
trusted fixture and Kerberos. A Linux client mounted with `sec=krb5i`,
read a seed, synced a new file and unmounted. The backing data matched.
This last mount used one machine principal.

### Multiplexing and descriptor exhaustion

One process served balanced loopback loads on tmpfs for 210 seconds
each. A cycle contains six RPCs. The latencies include waiting after the
scheduled start. The host was busy with other verification work.

| Sessions / exports | Cycles completed / scheduled | Cycles/s | p50 / p95 / p99 (ms) | CPU s | Peak RSS KiB | End FDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 / 4 | 134400 / 134400 | 639.664 | 0.516 / 10.900 / 29.529 | 31.39 | 9232 | 23 |
| 256 / 256 | 53760 / 53760 | 256.000 | 0.558 / 8.969 / 64.548 | 15.06 | 32212 | 1283 |

All writes replied UNSTABLE. Sixty cycles in the first run finished
after the window. Backing checks passed and shutdown took 1,009 and
760 ms. There was no matched Linux load or persistent storage here.
The slowest export p99 was 30.776 ms in the first run and 6,811.440 ms
in the second. Export 232 had an 8.811 s cycle starting near second
112 and a backlog that the aggregate p99 obscures.

With a 32,768 soft descriptor limit, 16,383 distinct file lookups on one
export took the process from 9 to 16,392 descriptors. Lookup 16,384
returned status 10018. A saved handle and a neighbor still worked.
After disconnecting the walker and waiting 93 seconds there were 16,393
descriptors, including the neighbor file. The [churn regression](restart.md)
with a 4,096 soft limit failed on lookup 4,078 in ephemeral mode and
4,076 in recovery mode, both at 4,096 open descriptors.

### Persistent storage

Both default and pre-drained storage-VM cuts passed CREATE, FILE_SYNC,
UNSTABLE plus COMMIT, RENAME and REMOVE on each server. The WRITE
fields were 2 for FILE_SYNC and 0 before COMMIT. After-load and
after-mount cuts passed on both, bringing the total to 24 of 24 trials
on the [dedicated cache disks](linux/persistent.md#dedicated-cache-disk-for-acknowledgement-cuts).
Both SQLite spill and
persistent takeover passed on both servers. In the separate two-writer
recovery run, client A hit the 10-second busy timeout on BEGIN IMMEDIATE
before the planned crash on both servers (11.737 s and 12.306 s).
That run failed and proved nothing about recovery. After the other
storage trials finished, a repeat with the same binary and timeout
passed both servers in 101.38 s overall. Both writers completed
16 transactions on GlideNFS. This does not explain the first timeout
or guarantee progress at sustained contention.

### Storage crash with clients still mounted

This build repeated the [double crash](#loss-of-the-storage-and-nfs-guests)
using the same probe, storage binaries and local replay settings as
`ab750964`. The pre-workload and post-kill object inventories had digest
`cff86e971a659a6b1d27642c959ac4df450b953a0116ec070c5522e39ba04b87`.
The mutating request count stayed at 33. A write covered the marker at
offset 9,439,250 in the saved cache. The trace contained three writes
and two flushes. GlideFS replayed six WAL entries and recovered six
dirty blocks with zero warnings. The clients recovered under lock in
6.480 s. The 64 MiB readbacks after handoff and after a clean drain
and cold restart both had SHA-256
`0f40133f7d4d6835fed1a863c69b8d3107682e20cf6eedd4e9367d970d96e116`.
The same cache survival and host assumptions apply.

## Earlier build ab750964

SHA-256 `ab750964cf79525cbe6c65367c4597b979b5251d6c5ea904341f839f5545152e`.
Before adding the ACCESS comparisons, `mise run verify` passed. The
wire profile covered 87 request pairs with 20 replays, two byte-identical
replies and independent backing observations. Both mounted cache
profiles passed all 11 steps on each server. Isolation checks rejected
foreign sessions, filehandles and state IDs in both directions.
Across seven disjoint [pynfs profiles](suite.md), this candidate passed
153 cases. Linux passed 150, with the same callback and binding
differences described below. An interrupted lease driver left a table
without an exit status. A complete rerun passed five on both sides.

### Name and filehandle errors

Two new disjoint [pynfs profiles](suite.md#protocol-errors-and-replay)
exposed five failures. Linux passed all 16 cases.

* On `8da43792`, RNM6, RNM7, SEQ9c and SEQ9d returned BADNAME for an
  empty component. The original failed before the retry in both SEQ
  tests. [LOOKUP](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.13.3)
  and [RENAME](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.26.3)
  require INVAL for empty names. After separating this case from
  reserved names, `5e11bd85` passed all nine error cases.
* PUTFH2 then returned STALE on `5e11bd85` for a three-byte handle.
  This server cannot issue such a handle. The shared lookup now checks
  length before consulting the handle index. [BADHANDLE](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.2.1)
  applies to impossible encodings. A previously issued handle for a
  deleted object still returns STALE. This build passed all
  seven session error cases and all nine earlier error cases.

The [signed wire client](kerberos.md#signed-nfsv41-operations) passed
with two principals, two exports, reconnect replay and live revocation.
The [restart client](restart.md) passed the ordinary, namespace, edge
and expiry runs with both AUTH_SYS and Kerberos integrity. These are
local wire tests. They do not establish authenticated kernel recovery.

### Acknowledged writes, metadata and SQLite

On the host filesystem, GlideFS reported 97.7% disk utilization.
All 20 attempts returned ENOSPC at byte zero during image seeding.
None exercised NFS. The [dedicated disk variant](linux/persistent.md#dedicated-cache-disk-for-acknowledgement-cuts)
used `GLIDENFS_STORAGE_VM=1` with the same builds listed below.
The first ordinary batch was interrupted during the sixth trial.
The following counts include only complete runs.

| Point at which storage was killed | Linux nfsd | GlideNFS |
| --- | --- | --- |
| CREATE, FILE_SYNC, COMMIT, RENAME, REMOVE | 5/5 | 5/5 |
| Same five after an explicit mounted-seed drain | 5/5 | 5/5 |
| After 128 write, commit and read cycles on 16 sessions | Pass | Pass |
| After a two-client lock, link and rename workload | Pass | Pass |

Each storage restart used the original local disk. The wire captures
recorded committed=2 on FILE_SYNC and committed=0 on the write before
COMMIT on both servers in both batches. The independent recovery
guest checked the filesystem and the driver compared the recovered
files and directory entries with its model. Shutdown checks also
passed. These cases permit background uploads.

Both servers passed three [SQLite crash tests](README.md#competing-batches-and-storage-death)
on separate volumes with the same VM option. With ordinary client
caching, two kernels contended for the writer lock and committed 33
transactions. After storage death, every recovered ledger entry and
the final counter agreed with the receipts. Two separate runs with
`lookupcache=none` checked rollback of an uncommitted spill and
recovery following takeover by the second client. All three used the
Unix VFS, DELETE journals and FULL synchronization. This evidence
covers serialized writers only. It does not qualify WAL sharing,
default-cache takeover or arbitrary SQLite workloads.

### Loss of the storage and NFS guests

The [four-guest test](linux/persistent.md#losing-both-vms-with-the-cache-disk-intact)
used `ab750964`, `GLIDENFS_LOCAL_REPLAY=1`, restart tracing,
ordinary deadlines and the following SHA-256 identities.

| Input | SHA-256 |
| --- | --- |
| Linux 6.12.74 kernel | `7cea037020729ded30667b7002bdadd24ced6e4f93456f62ad2a3922d56b7cc3` |
| Client probe | `5c5fa7b5bc3343a58addf8d39161cc358055e2ebc191d4a22a2f011edc0df74a` |
| GlideFS debug build from `457387d7` | `1b096277e8f0bd1e7a521d3fa941cdaa38f012bb21dcb47ef63321f7503df119` |
| MinIO | `7c5bd8512c6e966455b1d198209358b2d191c77a83ab377c4073281065fb855f` |
| Serialized test adapter | `878e2ebfa15cf851d6325dafc0d7f6ae4462e7b9828d59d8c77a3a5490fd7460` |

After the controller received A's fsync success it sent the storage
kill within 141 µs and reaped the NFS guest after 109 ms. Both exited
137. The order of signals does not establish the order of exits.
The NBD trace covered the marker at byte 8,914,962 with three successful
writes and two flushes. Both object inventories had digest
`b764fe4ba1438adc8485b23928baee79ce336b33ce3fc2cbd6d4638e6ca6b581`.
The adapter logged 33 mutating requests at both boundaries.

An independent copy of the crashed cache disk contained the original
36 bytes at offset 8,914,944 in the cache file after ext4 journal
replay. GlideFS replayed six WAL entries with six dirty blocks and
zero recovery warnings. The replacement saw the bytes before starting
the server and the same inode was observed after startup. Both clients
completed reclaim, checked lock exclusion and handed off the lock.
Storage was ready at 3.843 s, the server at 4.812 s and the recovery
check passed at 4.927 s. The final and cold-cache 64 MiB images both
had SHA-256 `473a4ac33c6769040f7f8bb2b09893fd08a076dea013978fe08092a8003d15f1`.
Read-only filesystem checks and multipart cleanup passed.

The same test on `5e11bd85` took 4.483 s. A trial on `8da43792` took
31.635 s. These observations on a shared host provide no latency bound.
The host, local cache disk and object store survived. This experiment
does not establish physical power-loss behavior, dependence on a
particular WAL record, object-only failover or native S3 semantics.

## Earlier build 8da43792

SHA-256 `8da43792fde7511b26f30c123647382270163f3b1aa37b9ab31bd975e5cacf3c`.

### Regression comparison after the VM launcher change

`mise run verify` passed the RPC, conformance, wire, isolation, mounted
and 113-case extended profiles. There were 87 validated wire pairs and
20 replay checks. Only two pairs were byte-identical. Both mounted
cache profiles passed all 11 steps per server. After rename the default
clients observed ENOENT after 29.716 s on Linux and 27.718 s on GlideNFS.
With lookup revalidation these times were 1 and 5 ms respectively.

Three additional [pynfs profiles](suite.md) used the same release binary.
Both servers passed the 16 tree cases. The two remaining paired runs
**failed on the Linux side**. GlideNFS passed CSESS20 and CSESS21 but
Linux sent no observed CB_NULL. GlideNFS passed DSESS9001 while Linux
accepted DESTROY_SESSION on the unbound connection. See the
[binding and callback analysis](suite.md#callback-probes-and-connection-binding). These
disjoint profiles account for 132 of the 266 cases. GlideNFS passed
132, Linux passed 129, and 134 cases were outside this run. The separate
five-case lease comparison later passed on both servers.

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

### Loss of the NFS guest

The release server passed all 98 library tests with the optional
Kerberos cases enabled and three independent authenticated wire runs.
The [VM cut](restart.md#losing-the-nfs-server-vm) used probe
`27a222c5bc126f72ae35b5172a52443a21493638cbbd9a204ba6ece84b9f29e2`.
The first controller never delivered the kill. It failed waiting for
the guest to reboot. Killing QEMU directly in the signal handler fixed
that defect. A memory-backed run recovered both clients in 1.966 s,
then failed during GlideFS shutdown with a cancelled flusher task.

Two further process-only trials with fresh HTTP connections from the
guest timed out on create before any restart. On disk, the following
VM cuts used the same sibling GlideFS and MinIO builds as above.
Each checked a successful fsync immediately before killing QEMU, exit
137, an unclean ext4 mount, file contents before starting the replacement,
both clients' lock behavior and handoff. Times include the new boot.

| Test adapter | Recovery | Independent storage result |
| --- | ---: | --- |
| `ae4e4ba2`, fresh guest connections, diagnostic 90 s step budget | 1.299 s | Images matched. Failed cleanup. A 502 during the second startup left a multipart upload behind. |
| `7b5d0bbc`, new adapter per storage service start, ordinary deadlines | 1.522 s | Both drains and stops passed, identical images and clean e2fsck. No remaining multipart files observed. |
| `7b5d0bbc`, added multipart listing and file checks | 1.648 s | Images matched. The second startup logged 502 errors, a metadata retry and a leaked multipart upload. Rejected. |
| `8b20d0bb`, independent upstream connections | 8.908 s | Failed first disconnect drain. After about 61 s between attempts the PUT failed within 2.005 ms. No matching request arrived at the adapter. |
| `0d500990`, longer idle lifetime on guest side and explicit idle probe | 3.872 s | Passed both drains, stops, multipart listings, staging file checks, image comparison, filesystem check and final file extraction. |
| `0d500990`, ordinary deadlines, no added pause | 7.559 s | Passed the same checks on a new volume. Both clients completed reclaim. |

On the 1.522 s trial the original and fresh-cache image SHA-256 was
`7b4a6c7caa9fd9f2dbbda5f4d354d42d48ed312e727c3793be3943a5f39f97d7`.
The connection resets recurred with a new adapter. A separate local
control created 32 objects and rejected three conflicting conditional
writes per object with HTTP 412. That control did not reproduce the
resets. Their cause remains open.

For the final two runs the adapter SHA-256 was
`0d500990902a88b85c2d1986355e7117c8d7740f7d96d367237ad227af750dcc`.
Rebuild it with Go 1.26.10 and the [local fixture instructions](linux/persistent.md#mounted-restart-and-clean-reopen).
Set `GLIDENFS_CRASH_VM=1 GLIDENFS_IDLE_PROBE=1 GLIDENFS_TRACE_RESTART=1`
and leave the ordinary step deadlines and guest-side HTTP reuse enabled.
The adapter received PUTs at 23:50:15 and 23:51:33 UTC, 78 seconds apart.
The replacement was ready after 3.761 s and both client traces showed
successful RECLAIM_COMPLETE. Both image digests were
`437561bb672a860da415f60ebd3c7a7348f23a7b93f207ef8086b840e98bd37a`.
With `GLIDENFS_IDLE_PROBE` unset on a new fixture, readiness took 5.580 s.
Both images had digest
`764e1bb84c6ea3c46e5b7d1b78d9ec3f0f040fd1d02d3279135fa60d8046cf9c`.
Both runs had no logged proxy failures, failed cleanup or metadata
startup retries. Two observations on a busy host cannot establish the
latency distribution or performance parity.

The storage VM and its cache survive every NFS guest cut. Disconnect
can trigger a drain before the replacement mounts. These tests do
not demonstrate recovery after loss of GlideFS, its WAL or the host,
and the serialized adapter cannot qualify native object storage.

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

## Power-loss durability

[`verify/powercut/powercut.py`](powercut/powercut.py) loses every write that no FLUSH or FUA made durable, then restarts GlideNFS from what is left. Until now "crash" in this evidence meant a killed process or a killed VM whose host cache survived (`linux/persistent.md`, `restart.md`), so audit rows D-10 to D-16 were unclaimed.

**Cut model.** ext4 sits on a loop device under `dm-log-writes`. The kernel logs every bio in durable order: a write completed since the last FLUSH is held back and logged ahead of that FLUSH, a FUA write is logged alone, and the harness drops a mark into the log after every acknowledged operation. Any prefix of the log is therefore a legal durable state, and the prefix up to an operation's mark is exactly what was durable when that reply left. For each cut point (every barrier plus every mark: 275 for the fixed workload) the harness copies the base image, applies the prefix, optionally adds writes that were in flight but unflushed (all of them, or a random subset), mounts it (journal replay), runs `e2fsck -fn`, and compares the namespace, sizes and bytes with the model worlds: the state after the last acknowledged operation, or the state with the next operation also applied. An observation may only differ where the contract allows it (an UNSTABLE write with no COMMIT may be absent or partial per page). On every image that passes the filesystem check (exact cuts and the unflushed-subset variants; `--server-variants` limits this, the runs below use all) it also starts the production binary (`setpriv`, `--recovery`) on the cut image, waits out the 90 s grace, reads every file over NFSv4.1 with an independent Python client (`powercut/nfs4.py`, not the Rust verify client), checks that COMMIT returns a verifier different from the first run's, and retransmits the acknowledged EXCLUSIVE4_1 create. Generation 2 restarts from the first run's final durable image on a fresh log, writes UNSTABLE, FILE_SYNC and COMMIT, and cuts that log too (a second power failure, including inside epoch publication).

**Workload (85 acknowledged operations).** FILE_SYNC and DATA_SYNC writes (including a hole write and sub-page writes), UNSTABLE plus whole-file and range COMMIT, UNSTABLE never committed, SETATTR size (grow, shrink, mid-page), mkdir, create, RENAME (over an existing file, across directories, a directory), REMOVE, SYMLINK, LINK, EXCLUSIVE4_1 create, churn, and a FILE_SYNC or DATA_SYNC write and a SETATTR size on files that still hold uncommitted UNSTABLE data (section H). `--workload-seed N --ops M` generates a random workload instead; it issues the same stable writes (sub-page included) and resizes on files with pending UNSTABLE data.

**Model for that interaction (RFC 8881 18.32.3, 18.3.3).** A FILE_SYNC4 or DATA_SYNC4 reply promises the bytes of that write and the size. Earlier UNSTABLE4 bytes carry no promise until a COMMIT, so in a page the stable write only partly covers, every allowed image holds the stable bytes exactly and the rest is either the UNSTABLE bytes or what was durable before them. A whole-page stable write, a COMMITted range and every acknowledged size stay exact (the oracle is never loosened for durable data). `verify/powercut/test_model.py` pins both halves (10 tests, run first by `aws-run.sh`).

**Run.** `verify/powercut/aws-run.sh` on a c8i.4xlarge spot instance (Debian 13, kernel 6.12.74+deb13+1, rustc 1.92.0), launched by the recorder's AWS lane; the harness runs as root on the instance, not in a nested guest.

| Run | Result |
| --- | --- |
| Baseline, unmodified server, fixed workload (85 operations), generation 1 | 825 jobs: 461 images checked, **all 461 restarted GlideNFS and read every file over NFSv4.1** (275 exact cuts plus 186 unflushed-subset variants), 0 red; 364 jobs skipped (no unflushed writes, identical to the exact cut) |
| Baseline, generation 2 (second power failure) | 66 jobs: 38 images, all 38 restarted and read over NFS, 0 red; 28 skipped for the same reason |
| Random workloads (`--workload-seed N --ops 150`, seeds 1 to 10, with stable writes and resizes on files holding pending UNSTABLE data) | 14,154 jobs: 7,854 images, **all 7,854 restarted GlideNFS and read over NFS**, 0 filesystem-level-only images, 0 red; 6,300 jobs skipped (no unflushed writes, identical to the exact cut). Earlier runs of this harness (7,478 seed images, 164 fixed-workload variants) were filesystem level only (`--no-server`) apart from the 238 exact fixed-workload cuts; that wording is withdrawn. A first pass of seeds 2 to 8 had gone red on one model gap, not a server bug: after a not-yet-durable extending write ext4 may leave the on-disk size at any page boundary between the old and new end (it advances `i_disksize` as data pages land); the model allows exactly those sizes |
| Mutants, flush class (production code drops or reorders a sync) | all red: `sync-noop` (every fsync a no-op), `commit-nosync` (COMMIT OK without fsync), `filesync-write-nosync` (FILE_SYNC4 WRITE replies before the sync), `filesync-sync-before-write` (WRITE syncs, then writes), `create-parent-nosync` (mkdir/symlink reply before the directory entry is durable), `link-nosync`, `open-create-nosync`, `remove-nosync`, `rename-nosync` (RENAME replies before either directory is durable), `setsize-nosync` |
| Mutants, claim class (not a flush) | all red: `filesync-lie` (UNSTABLE write answered committed=FILE_SYNC4), `verifier-static` (write verifier frozen across restarts: 6 of 7 images), `excl-verifier-lost` (retransmitted EXCLUSIVE4_1 create returns NFS4ERR_EXIST) |

`aws-run.sh` is a gate: it exits nonzero on a red baseline or seed, a run that did not finish, a mutant build or run that did not happen, or a mutant that does not go red with at least one RED image (a crash is not red). The run above exited 0 ("mutants red: 13 of 13").

Not every sync is observable. A cross-directory RENAME syncs the destination and then the source directory, but ext4 commits both entries in one journal transaction, so dropping only the source-directory sync cannot change any cut image; no mutant claims it.

No GlideNFS durability bug was found. Two harness bugs surfaced first and were fixed in the harness: loose model worlds let unflushed extras cross an operation boundary, and the exclusive-create retransmit needs its own RECLAIM_COMPLETE before the OPEN.

**What this proves.** At every FLUSH, FUA and acknowledgement boundary of these workloads, every acknowledged FILE_SYNC4 and DATA_SYNC4 write, every COMMITed range, and every acknowledged namespace operation is present after a lost-cache cut; no torn namespace state (the filesystem check passes and the names match a legal world); an UNSTABLE write with no COMMIT is absent or whole pages and the verifier differs after the restart; the exclusive-create verifier is stable; and the same holds after a second cut. Each of thirteen deliberate regressions turns the harness red: ten drop or reorder a flush in production code, three (`filesync-lie`, `verifier-static`, `excl-verifier-lost`) are durability claims that do not involve a flush.

**What it does not prove.** A drive that acknowledges FLUSH or FUA without persisting (D-02 stays a decision: `volume/storage.rs` refuses `nobarrier` mounts and the block device contract is GlideFS's); a write torn below one logged bio; bit rot; cuts inside a single bio; power loss with the process alive (D-05 in-place loss, a decision); workloads beyond the fixed 85 operations and the ten seeds run; stable writes that overlap pending UNSTABLE data only at the byte granularity the model's page candidates express; byte-range locks, delegations and multi-client interleavings (one client, one slot).

## Real-client filesystem suites: xfstests and Connectathon at 18371d6

First run of the standard filesystem suites against GlideNFS. The same Linux 6.12.74+deb13+1-amd64 NFSv4.1 client (`mount -t nfs4 -o vers=4.1,proto=tcp,hard`) mounted GlideNFS and Linux nfsd in turn, on separate AWS spot instances (server c8id.4xlarge, client c8i.2xlarge or c8id.4xlarge, same AZ). The server box and its local ext4 (default options) are the same for both. nfsd: `rw,sync,no_root_squash`, 128 threads. GlideNFS: the production build of `18371d6` (no `fixture`), `--recovery --attested`, two exports on two server IPs, `RLIMIT_NOFILE` 1,024 for generic/001 to generic/475 and 65,536 for the rest (see the table). xfstests is `71641219a506` (fstests, `FSTYP=nfs`, TEST_DEV and SCRATCH_DEV the two exports). Connectathon is cthon04 `86a4501a`. Runner: [fstests.sh](fstests.sh), diff: [fstests-diff.py](fstests-diff.py), per-test verdicts: [fstests-results/](fstests-results/).

| Suite | Linux nfsd | GlideNFS |
| --- | --- | --- |
| Connectathon basic, general, special, lock | 4 of 4 pass | 4 of 4 pass |
| xfstests `-g quick` (643 tests with a verdict) | 115 pass, 1 fail, 527 not run | 96 pass, 5 fail, 542 not run |
| xfstests `-g auto` (794 tests with a verdict) | 153 pass, 2 fail, 639 not run | 134 pass, 6 fail, 654 not run |

Tests failing on both: generic/169, generic/363. Tests that pass on nfsd and fail on GlideNFS, all [design limits](../ARCHITECTURE.md#limits-of-this-implementation) reproduced on a live server:

| Tests | Cause |
| --- | --- |
| generic/123, 128, 378 | One OS identity per export. The AUTH_SYS uid is ignored: user `fsgqa` removes a root-owned file in a 0755 directory and reads a mode 0600 file. |
| generic/696 | `mkdir -m 000` (and 100, 300) and `chmod 000` on a directory return PERM: directory CREATE and SETATTR that would remove owner read or search are rejected. |

Tests that pass on nfsd and are not run on GlideNFS because the suite's probe fails (all design limits): `chown 4242:4242` returns PERM (generic/087, 088, 126, 193, 314, 317, 355, 597, 598) and `mknod c 1 3` returns NOTSUPP, as device nodes are disabled (generic/184, 306, 401, 423, 434, 564).

Open finding. generic/476 (fsstress, 4 processes) hangs for good when the server's soft `RLIMIT_NOFILE` is 1,024, the systemd default: the resident handle budget is 1,024 / 4 / 2 exports = 128, all 128 nodes are pinned by OPEN state, and every OPEN or LOOKUP of a new node gets DELAY (`handle_table_refused`). The client does not recover: the state is freed only after it unmounts and its lease expires. Raising the limit to 65,536 gives 1,024 handles and the same fsstress run finishes in 95 s with no refusals; generic/476 to generic/811 then ran clean. The server does not raise its own soft limit.

## Real file owners: documented differences from Linux nfsd (xfstests)

xfstests' owner tests (generic/087, 088, 123, 126, 128, 193, 314, 317, 355, 378, 597, 598 and 696) ran on an export with `owners` on (`owners/identity` at f9301050) and on Linux nfsd with the same client and server disk: nfsd passed all 13; generic/598 was not run on GlideNFS. Two failures are design and stay:

| Test | Difference | Cause |
| --- | --- | --- |
| generic/597 | A hard link that `fs.protected_hardlinks` forbids is refused even when the client has switched the sysctl off. | LINK is made as the caller on the server, so the server host's `fs.protected_hardlinks` applies. Linux nfsd does not apply it. |
| generic/696 | `mknod` of a character device is refused. | Device nodes are disabled, as on Amazon EFS. |

The third failure of that run, generic/193 (a non-owner's chown that changes nothing succeeded), is fixed in 93d6b882. Later groups found generic/125 (a writer who does not own a file got EPERM from `ftruncate`), which [the sweep](owners/sweep.py) now covers.

## A stock Linux client mounts with Kerberos

Debian 13, Linux 6.12.122, nfs-utils 2.8.3, client and server on one machine.
Plain `rpc.gssd` and, as a second case, GSS Proxy; `krb5`, `krb5i` and
`krb5p`; GlideNFS with owners off and on, and Linux nfsd. Each mount without a
size option wrote 64 MiB and read the same bytes back, on the wire and on the
server's disk: 18 of 18. GlideNFS advertised 256 KiB, nfsd 1 MiB. The server
before this change (462af846) refused every plain `rpc.gssd` mount and every
GSS Proxy mount with owners on, and failed the GSS Proxy write with owners off
with EIO.
