# Auditing the NFSv4.1 requirements

[Duvet](https://awslabs.github.io/duvet/specifications.html) finds candidate
requirements and connects quoted text to source. A link makes a claim
that needs [independent behavioral evidence](../methodology.md). Neither
the number of links nor a green report establishes conformance.

Run on Linux or macOS from the repository root with Python 3.11+, curl, Cargo and Mise.
The first run installs Duvet 0.4.3 under `target/duvet/tools` with its
published lockfile and caches RFC Editor inputs. The lockfile includes
yanked transitive versions. This tool stays outside the server workspace.

```sh
mise run verify:requirements -- --refresh
python3 -B verify/duvet/test_audit.py -v
mise run verify:requirements -- --strict
```

* The default audit checks the reviewed inventory, source links and
  [operation inventory](../operations.tsv). Omit `--refresh` for cached inputs.
* The controls run Duvet against disposable copies. They include an
  empty source selection, absent or partial links, an adjacent unrelated
  statement, a wrong rule, a one-character quote error and removed inputs.
  Additional controls change the XDR, headings and feature conditions.
* **Strict mode currently fails.** It requires both kinds of link on
  every extracted row. It does not classify applicability or run the
  server. Keep the actual gaps visible. A client obligation or license
  clause needs classification, never an invented Rust link.

Every audit run first [checks the citations](citations.py) in `verify/audit/`:
a `path::name` anywhere, and a test or file named in a row's status, must be in
the tree. A renamed or deleted test fails the audit until its rows are updated.
Cite new tests as `path::name`.

## Automatic worklist

Run `mise run verify:requirements` once per checkout. Each subsequent
`mise run check` refreshes **`target/duvet/worklist.md`** before Rust
checks. The audit uses the cache offline and discards its temporary
directory. A new checkout prints a setup hint and runs the Rust checks.
Missing or changed inputs after setup fail the audit. Run
`mise run verify:requirements -- --refresh` to download the inputs again.

Start with required operations whose definition sections have no
extracted rules. Read their prose and check cross-cutting requirements.
The table counts only the listed sections and their subsections.
Use the source list below it to check applicability, add missing links
and inspect unmatched keywords. For 11 extractions that share spans, the
worklist keeps each raw Duvet location and shows the field and byte
offset recovered from the original line breaks. The audit checks the
section, extraction line and unique match for each quote. Links at a
shared span cannot count for a field until its location is unambiguous.

The file reflects the last audit. Edits require another run. Audits in
one checkout take a file lock, remove the old worklist and replace it
only after checking the report and source links. Strict mode still
writes the worklist when its only failure is open rows. An explicit
audit also saves the full run described below.

### COMMIT worklist

The [pilot table](commit_pilot.py) groups the 14 source blocks by
behavior. The 36 related passages cover stable storage, COMPOUND,
stateids, verifiers, channel limits, slot state and persistent sessions. The audit checks
their corrected sections, the §18.3 offsets, the number of
dispositions at each one, and the names and codes of all 19 errors
against the RFC tables and XDR. Read each remaining check alongside
the observation. A linked outcome applies only to the case it names.
The summary counts server behaviors with observations. Each peer has
its own column for all 19 errors. Count each status once per peer at
COMMIT if seen there. Otherwise show the operation that returned it
or a dash for no observation. A refused WRITE leaves a verifier change
unobserved. An [inapplicable persistent-session error](../methodology.md#dead-sessions)
still has no direct observation. Client duties
have their own rows. They do not create server citations. With no current
build attached, the worklist shows only the inventory. These counts
measure the observations available for the named build. They cannot
estimate effort or certify closure.

The separate verified count requires a decision for each behavior.
The first decision covers COMMIT argument framing at byte 1123092.
It requires the audited Duvet locations, named production proof,
passing caller test, paired live test and fresh independent reads of
the argument and conformance captures on one build. The success
payload requires both §18.3.2 locations, the production append proof,
prefix and reply budget tests, and the operations, access and budget
profiles. The [handle check](#current-filehandle-preservation) uses
the Rust type system and caller and wire tests. The
[COMPOUND decisions](../methodology.md#commit-completion-inside-compound)
also require the three §16.2.3 pairs, exact error body, stop, continuation
and status checks. The three generic sentences have only been tested
here for COMMIT. The current stateid decision requires retirement
on both peers in both profiles and the special CLOSE argument.
The [request decisions](../methodology.md#commit-input-boundaries)
require five source pairs, the fragment and admission proofs, exact
caller tests and the paired limit capture. Verify size, excess, operation
count and placement separately from the recommendation to report the
crossing operation. An incomplete record cannot verify a row. Other behaviors stay open until their own
decision checks exist and pass. Linux discrepancies remain visible.

[Verifier continuity](../methodology.md#commit-verifier-scope) and uniqueness
share one Duvet sentence. Its decision covers continuity. The separate
[restart decision](../methodology.md#write-verifier-after-restart)
requires both loss clauses, three process starts, both persistent
recoveries, caller tests, Stateright histories and the Verus increment
and encoding proofs. It applies to a fenced recovery export.
[Slot and reply decisions](../methodology.md#slot-progress-across-commit-retries)
require the production contracts, Stateright and caller tests where
applicable, plus fresh decodes on both peers. A later error may follow
a successful sync. Read the terminal opcode before interpreting it.

The decisions section lists the individual Verus contracts and caller
tests for batch selection, delayed errors, session replay and reply
space. It requires
each named proof and its corresponding passing test cases on the same
build. Read the stated limits before using a result. In particular, the
test for pending writes under a short reply budget bypasses the session.
The [paired guest test](../methodology.md#linux-and-glidenfs-at-the-same-reply-boundaries)
checks negotiated limits, replay and actual sync events. Read `budget.json`
alongside the worklist for observed Linux differences. Each audit must
reproduce that report from both peers, including all 14 negative controls.

The [input boundary cases](../methodology.md#commit-input-boundaries)
produce `args.json` and `limits.json`. The worklist requires both peers,
the exact test executable and invocation, 14 argument controls, 11
request-limit controls and the named admission proof. Check the
terminal operation before assigning an error to COMMIT. Separate the
status, the stopping point, the slot sequence ID and its cached reply.
The paired request exceeds the grant within the final COMMIT. Section
2.10.6.4 permits an earlier stop and recommends the crossing operation.
The worklist preserves both statements and the observed choice.
It separates cached successes from cached later errors. The
[oversized SEQUENCE error](../methodology.md#a-sequence-error-larger-than-the-grant)
requires a named passing dispatcher test and the
[paired TCP captures](../methodology.md#tagged-commit-over-tcp).
The paired comparison is blocked. Historical captures do not count
towards a new build. The dispatcher observation remains separate.

The [uncached reconnect case](../methodology.md#uncached-commit-after-reconnect)
records eleven exchanges per peer in `uncached.json`. Twelve controls
check the request, original and retry errors, reconnect, slot advancement,
and backing data. Require the second result at COMMIT itself.

The [saved-handle case](../methodology.md#saved-handle-after-last-link-removal)
records thirteen exchanges per peer in `stale.json`. Thirteen controls
check the object, reported filehandle lifetime, result order and backing
data. Only STALE at opcode 5 counts toward direct COMMIT errors.

The [mounted reader](mounted.py) compares all 15 controller steps with
the ordered results from each Linux guest on both servers under both
cache profiles. It checks probe and kernel identities, mount options and
clean completion. This supports the application observation at 1126457.
The file data is visible on reopen after explicit fsync. RPC selection,
implicit close behavior and persistence across a crash remain open.

An audit without a valid build lists the same obligations with no
observations. Each attachment rechecks the retained Nextest selection,
JUnit results, executables, proofs and independent decodes. Omitting
the optional storage profile leaves the recovery observations empty.
A broken recorded storage profile invalidates the attachment. The
[method](../methodology.md#commit-worklist-observations) distinguishes
these cases. Automatic closure is still open.

### Current filehandle preservation

RFC 8881 §18.3.3 byte 1124770 requires COMMIT to preserve the current filehandle.
Recheck the [saved handle cases](../methodology.md#commit-with-a-saved-filehandle)
and the plain GETFH calls. In each of two profiles on each peer the
independent reader requires 21 successful originals and their duplicates.
It checks each opaque handle against the setup calls before reporting
file names in `commit.json`. It also changes just the duplicate GETFH
after COMMIT (37, 601) and requires rejection. Directory errors supply
no success observations. The separate access matrix does not contribute
to these counts.

The worklist requires both the [dispatch test](../../crates/glidenfs/src/volume/writeback/tests.rs)
and the 84 original and 84 duplicate GETFH observations after a fresh
decode. Missing or changed witnesses prevent attachment. The test
also requires a shared receiver for the production method. See the
[proof boundary](../methodology.md#commit-with-a-saved-filehandle).
Filehandle preservation cannot establish durability.

## Recording a build

**Current recordings are partial.** The [paused comparison](../results.md#partial-recording-at-983dfe1)
stays on the roster. The fixture and reference verdict both show
BLOCKED. The recorder rejects a stale report, capture, command or
passing verdict for either. It checks the remaining profile and writes
the worklist before exiting nonzero with `partial recording saved`.
Only that exact outcome indicates a successful partial recording.
An unexpected failure, missing dependency or broken readback prevents
attachment. Recheck the partial record using
`python3 -B verify/duvet/audit.py --offline`.

Run on a trusted Linux host with the [KVM fixtures](../linux/README.md),
[upstream client](../suite.md#live-comparison) and
[workspace build dependencies](../../README.md). Put cargo-nextest
(tested with 0.9.140) and cargo-verus 0.2026.11.02.8bf68ee on PATH.
Install Rust 1.92.0 and the proof toolchain 1.99.1 with rustup. Use a
temporary filesystem that permits execution and has room for two fresh
Cargo builds and the guests. Use the [virtual environment](../suite.md#live-comparison)
at `target/pynfs-env` even if the system Python can run pynfs. Both
independent readers use its interpreter.

```sh
mise run verify:requirements
python3 -B -m unittest discover -s verify/duvet -v
TMPDIR=/dev/shm mise run verify:evidence
```

Every evidence step records its own result in `results.json`, and a failed step
does not stop the later ones. The recording still exits non-zero, and the audit
leaves unverified every row that reads a step that failed or never ran. `audit.py
--record --only commit` runs just the steps the COMMIT readback reads (derived from
`build_summary`); `--only 'live_ext4_operations'` takes a step-name glob. A selected
recording is labelled partial with its selector and never counts as the full
release recording, which needs every step.

The [delayed writeback pair](../linux/README.md#delayed-writeback) needs
the device-mapper fixture tools. A collected profile may contain a
**FAILED** Linux comparison. It records that verdict only after checking
all four original COMMITs, their retries and the two Linux guest logs.
The candidate CLOSE trial also requires the first COMMIT after remount,
its replay and recovered data. Check all 15 files and 55 named controls. Any
incomplete run, unexpected failure or failing candidate blocks attachment.
The separate [concurrent cases](../methodology.md#writeback-during-commit)
require four additional boots, 13 files, 35 rejection controls per
candidate case and the Stateright result for 60 schedules. A direct
IO at COMMIT in one timing leaves the other timing's outcome intact.
To repeat just the [independent readback](../methodology.md#delayed-writeback-evidence)
without starting guests, use the recorded kernel digest.

```sh
dir=target/duvet/$(cut -d' ' -f1 target/duvet/evidence.current)
kernel=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["linux"]["image"])' "$dir/results.json")
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_writeback.py "$dir" "$kernel" | cmp - "$dir/writeback.json"
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_overlap.py "$dir" "$kernel" | cmp - "$dir/overlap.json"
```

The [three-start recovery test](../restart.md#three-instance-recording)
needs an ext4 checkout target even when the build runs on tmpfs. Each
audit rechecks its exchanges and backing observations. The [Linux resend
recordings](../restart.md#linux-resend-recording) use the same filesystem
requirement. Both a held COMMIT and a disconnected client must pass the
wire, kernel trace and backing file checks for the recorded build.

For the [eighteen storage trials](../linux/persistent.md#commit-range-recovery),
set `GLIDENFS_RANGE_CUTS=1` and the local GlideFS and MinIO paths before
recording. Without this option the worklist explicitly reports unrecorded
range recovery. The [reader](commit_range.py) reopens the trial's private
images and captures on each audit. The prefix, suffix, shared, two-file and hard-link pairs need
`/usr/sbin/debugfs` to compare the captured modification times with the
recovered inodes. Controls change the file ID and timestamp, drop required
bytes and exercise permitted values outside each range. The two-file
case also rejects a switched target or an extra sync on the monitored
inodes. The hard-link case compares two recovered names and both inode
timestamps with the post-WRITE attributes. Every cut needs a timing
record through confirmed storage exit. Retain the original paths. Changing
or losing these artifacts invalidates the attachment.

The same option runs [persistent reclaim](../linux/persistent.md#commit-after-reclaim)
against both servers. Preserve the two stores and the recording's
`reclaim/` directory. Offline readback compares the saved wire replies,
guest snapshots and independent images before and after resend.

Check for `## Exact build evidence` in `target/duvet/worklist.md` and
the range trial if requested. Recording must fail when the readers
cannot reproduce the results. An ordinary source audit can still publish
a worklist explaining why evidence is unavailable. The build section links the private
`results.json` and raw logs. The local directory also retains the exact
server, verifier, mount probe, test executables and captures. Each run
starts with a private source copy and empty build directories. It builds
the release with the same Kerberos features as `mise run check`. To
require a particular candidate, set `CANDIDATE` to that binary. A byte
mismatch aborts recording. Without this variable, the recorded identity
always refers to the retained server in that run.

The recorder passes the retained release verifier to
`verify/pynfs.sh --verifier` for case selection, registry checks and
comparison. Audit its logged digest against the release verifier. The
standalone script builds a debug verifier by default.

| Evidence | What it establishes |
| --- | --- |
| Nextest list and JUnit, Cargo doctests | Named tests ran against test builds from this source. Ignored tests stay visible. |
| Hegel | The evidence profile runs the properties binary one test process at a time. It records the generated engine lock and shared library. Both [overlapping writes](../methodology.md#overlapping-write-visibility) and [reply limits](../methodology.md#commit-reply-limits) must pass for the COMMIT attachment. Ignored properties remain visible. |
| Stateright | The [replay model](../replay.md), two-restart recovery and [COMMIT batch model](../methodology.md#commit-batch-histories) check bounded histories. |
| Verus | The kernel crate passed whole-crate verification. The raw `proof.json` is a stream of JSON objects including dependencies. Only the GlideNFS report supplies the kernel verdict and function list. These are source contracts, with a separate compiler and proof toolchain. |
| Eleven paired ext4 cases and five CLI profiles | The release server ran against live fixtures. Each trial checks its recorded server digest. Linux findings remain separate. |
| [COMMIT decoder](commit_wire.py) | Pinned pynfs bindings check 34 calls and 34 retries on each peer in release and ext4. The separate access test adds 12 calls and 12 retries per peer. COMMIT alone and before GETFH without SEQUENCE check OP_NOT_IN_SESSION on each peer and profile. Re-decode on each audit. Require 59 named controls including the missing-pair check, 34 pair omissions and the duplicate GETFH control on each profile and peer to fail for the expected reason. |
| [Reconnect](../methodology.md#commit-after-disconnect) | Check one separate COMMIT and its subsequent RENAME marker per peer in each profile, with independent observation before the retry. Only the driver sees the original send and socket close. |
| [WRITE stability](../protocol.md#write-inputs-to-commit) | Regenerate Table 20 and check nine possible pairs. Decode empty and one-byte writes for all three levels in both paired profiles. |
| [Server identity](../methodology.md#commit-verifier-scope) | Match the EXCHANGE_ID and CREATE_SESSION for each client to the session used on the wire. Compare the two logical servers in the writeback fixture separately. |
| [COMMIT in a compound](../methodology.md#commit-within-a-compound) | Check CLOSE with the current stateid followed by TEST_STATEID. For ISDIR, check the omitted CREATE on both clients and the backing filesystem. After successful COMMIT and GETFH, check a failing LOOKUP and its duplicate. Count these separately from the 34 pairs. |
| Extended pynfs | On readback match the server digest and both peers’ arguments to the recorded roster, then recompute all 114 outcomes per peer from the original logs and statuses. The other 152 cases remain unrun in this profile. |

Each Nextest process for `glidenfs::properties` clears the same temporary
export at startup. Only that binary is serialized by the [profile](nextest.toml).
Other tests still run in parallel. The collector clears inherited
`HEGEL_*` overrides and uses the suite's settings. The pinned frontend
builds hegeltest-c 0.49.0 in a nested Cargo invocation. Its dependency
lock is recorded at build time. The workspace lock alone cannot
reproduce the engine. The collector checks the version, retains the
library and checks the hashes again after testing.

Each new recording clears the previous selection. An interrupted or invalid run leaves an
incomplete result with the command and available logs. A later local
check validates the selected record, files, source and Duvet mapping
again. The source digest covers Cargo manifests and lockfile, pinned
toolchain, Mise file, local Cargo configuration and non-Markdown files
in crates and verify, excluding Python caches. Keep behavioral inputs
out of documentation. The report uses a local trust model. Hashes catch
stale and damaged files. They cannot authenticate a host that controls
both artifacts and hashes.

Only `verify:evidence` assembles this record. Routine checks do not
launch guests, rerun the proof toolchain or import unrelated results.
An arbitrary external candidate can still use `mise run verify` for a
separate comparison. The worklist associates §9.7 links with the share
matrix, production scan and live OPEN tests. Four §18.3 links identify
wire observations. Reproduce the latter in the same pynfs environment
with the private evidence directory as the argument. Only run this on
a trusted local build, since it imports the retained generated bindings.

```sh
read -r run hash <target/duvet/evidence.current
dir="target/duvet/$run"
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_wire.py "$dir" | cmp - "$dir/commit.json"
```

No rule automatically becomes conformant. Full upstream coverage,
persistent GlideFS and the other [qualification gaps](../protocol.md)
remain separate.

## Reading a run

Every run prints a fresh directory, so generated requirements from a prior
run cannot satisfy the next one. Open `report.html` for navigation.
`report.json` is Duvet v2. `links.tsv` lists the corrected source name,
starting byte offset, level and exact implementation and test locations.
Duvet can count overlapping references. The audit requires each link to
match the entire range, checks the normalized quote and rejects orphan
annotations. `share-query.log` records the native implementation and test
query for the four reviewed §9.7 rules only.

The audit pins the sorted requirement byte ranges and levels separately
from their citations. The link fingerprint includes the file and next
Rust line. When adding links, compare the affected entries and their
actual behavior before changing the fingerprint. A source position
cannot establish reachability, the truth of an annotation or a passing test.

## Operation inventory

The five tab-separated fields in [operations.tsv](../operations.tsv) are
name, baseline status, decimal opcode, conditional feature status and
definition sections. A dash means the feature cell is blank. Keep the
five prohibited v4.0 operations with their numbers and `N/A` definitions.
The two ILLEGAL sentinels have their own headings outside the tables.

Compare the two operation enums and four argument and result unions in
[RFC 5662](https://www.rfc-editor.org/rfc/rfc5662.html) with the XML in
[RFC 8881 §16](https://www.rfc-editor.org/rfc/rfc8881.html#section-16)
and [§19](https://www.rfc-editor.org/rfc/rfc8881.html#section-19).
Strip XDR line markers and leading rpcgen passthrough markers and compare
whitespace-separated tokens. Numbers must be unique within each channel.
Check the operation headings against those numbers. Resolve each table
reference to its XML anchor, preserving both [§18.45](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.45)
and [§13.12](https://www.rfc-editor.org/rfc/rfc8881.html#section-13.12)
for SECINFO_NO_NAME.

[Section 17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) is a
summary. Read each operation's prose before deciding applicability. For
example, table 17 lists CB_SEQUENCE as optional with conditional requirements.
[Section 20.9.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.9.3)
still requires it exactly once at the start of every CB_COMPOUND. The
[slot recall consumer](../../crates/verify/src/wire/backchannel/recall.rs)
checks that order for a particular callback. Matching declarations cannot
prove what a server sends.

## Where extraction loses information

[The source pins](audit.py) cover [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881.html),
the [XDR](https://www.rfc-editor.org/rfc/rfc5662.html),
[versioning](https://www.rfc-editor.org/rfc/rfc8178.html) and
[layout guidance](https://www.rfc-editor.org/rfc/rfc8434.html).
The audit applies verified [7324](https://www.rfc-editor.org/errata/eid7324)
and [7386](https://www.rfc-editor.org/errata/eid7386) before extraction.
The audit also applies verified
[6308](https://www.rfc-editor.org/errata/eid6308) and
[6611](https://www.rfc-editor.org/errata/eid6611).
[errata.json](errata.json) is the reviewed list of the five documents' reports,
pinned by hash; it retains the other reports, including the predecessor's
records for [§1.1 review](https://www.rfc-editor.org/rfc/rfc8881.html#section-1.1).
Applying predecessor corrections wholesale would overwrite newer rules.
A refresh checks the pinned documents and compares the errata with the live
list ([who reviews a change](../README.md#errata)). New RFCs and updates
still require checking the [RFC Editor record](https://www.rfc-editor.org/info/rfc8881/).

The [supplements](supplements.txt) select text from the original line
numbers. They restore context around repeated sentences and add unkeyed
rules such as share conflicts. Explicit levels are review judgments.
For [COMMIT](../protocol.md#commit-obligations), AUTO preserves the
absence of normative keywords. The audit compares the three XDR
declarations to RFC 5662. A separate control compares each corrected
paragraph with the non-whitespace byte positions Duvet selected.
Repeated wording must match in the intended subsection. The
original XML in `structure.tsv` exposes paragraphs, definitions, tables,
pseudocode and XDR for separate review. In table 18, for example, the
client's negative recommendation for EXCLUSIVE4 spans two lines mixed
with a different column in the plain text. Check the XML cell.

`unmatched.tsv` lists the file, corrected line, byte offset and keyword
for every occurrence outside the matched ranges. These are review leads.
The current 57 occurrences group as follows.

| Context | Corrected text lines | Occurrences |
| --- | --- | ---: |
| Keyword definitions | 5662 83–84, 8434 305–307, 8881 443–444 | 31 |
| Headings | 8178 1165 and 1224, 8881 1781, 4996, 5007, 5153, 5209, 5412, 5516 and 20961 | 13 |
| Feature status terminology | 8178 199, 220, 231, 236 and 1152 | 7 |
| Layout validation discussion | 8434 605–606, 625 and 631 | 4 |
| ACL guidance and historical EXCHANGE_ID text | 8881 7110 and 31482 | 2 |

A keyword can occur several times in a single requirement. An obligation
can also have no keyword at all. See the [measured gaps](../results.md#duvet-source-audit)
before using any counts.
