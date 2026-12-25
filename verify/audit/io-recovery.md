# Audit: WRITE, READ, data durability and crash recovery (lane io-recovery)

Read-only source audit at `origin/main` 7a34b01. No Rust was built and no
server, VM or recording was run. Every "covered" cites an assertion read in
the source. Every other check is "none". Paths are relative to the repository
root; `crates/glidenfs/src` is abbreviated `src/`.

## 1. Scope

Covered, from `rfc8881.txt` (pinned copy in `~/.cache/tmp/gnfs-programs/rfc`):

* §18.32 WRITE (all of 18.32.1 to 18.32.4), Table 20, §15.1.8.4 and §15.1.8.8.
* §18.22 READ (all of 18.22.1 to 18.22.4).
* §18.30 SETATTR, only where `size` changes data (18.30.3 to 18.30.4, §9.1.8
  access-mode text at lines 8895 to 8990 of the RFC file, §9.1.2).
* §8.2.3 special stateids as they reach READ, WRITE and SETATTR.
* Durability: Table 20 contract and the stable-storage definition at
  18.32.4, as realised by `src/volume/writeback.rs`, `src/volume/durable.rs`,
  `src/volume/epoch.rs` and the storage contract in `ARCHITECTURE.md`
  ("Writeback and COMMIT", "Restart on ext4") and `verify/linux/persistent.md`.
* §8.4 (8.4.1, 8.4.2, 8.4.2.1, 8.4.2.1.1, 8.4.3 including both edge
  conditions and the two mandatory strategies), §8.5, §8.6, §18.51
  RECLAIM_COMPLETE (both forms), §2.10.13.1 and 2.10.13.2 as they decide
  BADSESSION, DEADSESSION and STALE_CLIENTID across a restart, §15.1.9
  (COMPLETE_ALREADY, GRACE, NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT), and
  the reclaim halves of OPEN (`CLAIM_PREVIOUS`, §9.11 and 18.16.3) and LOCK
  (`reclaim=TRUE`).
* XDR (RFC 5662): `WRITE4args/res`, `stable_how4`, `READ4args/res`,
  `RECLAIM_COMPLETE4args/res`, `open_claim4` for `CLAIM_PREVIOUS`.
* Errata: 6308 (verified) words the WRITE floor as "at least as high as that
  requested" (W-31); 7324 and 7386 do not alter any row here. No updating RFC
  (8178, 8434) touches these sections.

Not covered or only cross-referenced:

* COMMIT and every row shared with it: list as "see COMMIT pilot"
  (`verify/protocol.md` "COMMIT obligations", `verify/results.md` "COMMIT channel
  boundaries"). Shared rows here are W-03, W-07, W-08, W-09, W-18, D-01 to D-04, D-07.
* ALLOCATE, DEALLOCATE, COPY, READ_PLUS, SEEK, IO_ADVISE (NFSv4.2): inapplicable.
  GlideNFS accepts minor version 1 only (`src/nfs.rs:54-55` answers
  MINOR_VERS_MISMATCH, 10021, for any other minor; an unknown opcode inside a session
  falls to `_ => Err(NOTSUPP)`, `src/volume.rs:655`). Pynfs `ALLOC*` and the other `v4.2` rows in
  `verify/pynfs.tsv` are group `v4.2`, not applicable.
* Delegation-conflict rules in 18.22.4 and 18.32.4 ("recall delegations"):
  no delegation is ever granted (OPEN returns delegation type NONE,
  `src/volume.rs:863-870`; `WANT_DELEGATION`, `DELEGPURGE`, `GET_DIR_DELEGATION`
  refuse, `verify/protocol.md` "Optional operation refusals"). Rows say
  inapplicable and cite the lane that owns the refusal.
* pNFS errors on READ/WRITE (PNFS_IO_HOLE, PNFS_NO_LAYOUT): server advertises
  NON_PNFS (`src/session.rs:42, 439-441`), inapplicable.
* Identity: READ and WRITE permission checking runs as the request's user
  (ARCHITECTURE.md "Real file owners"); rows R-02 and W-02.
* Not done: independent comparison against Linux nfsd for any row marked
  "y" below; recordings; any Verus or Stateright run.

## 2. Obligation table

Column key. Kw: M MUST, S SHOULD, MAY, - unkeyed. Party: S server, C client.
Disp: A applicable, C client-only, I inapplicable. Cmp: needs Linux nfsd or
real-client comparison. Status: covered, gap (no independent check), bug
(suspected-bug, see section 3).

### 2.1 WRITE (§18.32)

| id | RFC and quote | Kw | P | Disp | Production path | Existing independent check | Cmp | Proof candidate | Status |
|---|---|---|---|---|---|---|---|---|---|
| W-01 | 18.32.3 "The server MAY write fewer bytes than requested"; 18.32.4 "SHOULD NOT return an error unless no data was written at all" | MAY, S | S | A | `src/volume/writeback.rs:347-358` single `pwrite`, `n==0` becomes IO; reply count `n` | `writeback/tests.rs:35-60` asserts count == data.len(); no short-write test | n | `short_write_result(n,len)` is trivial; none | covered: `rlimit_fsize_fails_the_write_and_keeps_the_process` (a write crossing RLIMIT_FSIZE returns the short count 4096), `crates/glidenfs/src/nfs/tests/volume/io.rs::w_24_a_write_above_the_advertised_maximum_is_a_short_write` |
| W-02 | 18.32.3 "If the count is zero, the WRITE will succeed and return a count of zero subject to permissions checking" | M | S | A | `writeback.rs:334-358`: `fd()` runs the stateid, OPENMODE and (anonymous) reopen permission check before `store()` returns 0 | `writeback/tests.rs:405-421` zero-length write at all three levels succeeds, count equals length. Permission-denied case: none. Identity is the identity lane | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/handles.rs::a_zero_length_write_is_subject_to_permissions_checking` (non-root child, `volume/unprivileged.rs`: ACCESS on a 0444 file, count 0 once writable) |
| W-03 | 18.32.3 FILE_SYNC4 "MUST commit the data written plus all file system metadata to stable storage before returning"; "Any other behavior constitutes a protocol violation" | M | S | A | `writeback.rs:376-388` `store()`, `export.sync(&fd)` (fsync), `pending.drain` | Table 20 pair check `writeback/tests.rs:52-54`; recovery cuts in `verify/linux/persistent.md`. See COMMIT pilot for the cut tests. Storage-level assumption in D-02 | y | see D-02 | see COMMIT pilot |
| W-04 | 18.32.3 DATA_SYNC4 "MUST commit all of the data ... and enough of the metadata to retrieve the data" | M | S | A | `writeback.rs:359-388`: `requested==1` takes the stable branch, replies FILE_SYNC4 (stronger, permitted by "implementor is free to implement DATA_SYNC4 in the same fashion") | `writeback/tests.rs:100-103` level in {1,2}; the six pairs in `verify/fixtures/write-stability.in`; `budget_exhaustion_requires_stable_writes_until_permits_return` (`writeback/tests.rs:459`) asserts reply 2 for stable 1 | n | - | covered (Table 20 pair); durability via D-02 |
| W-05 | 18.32.3 UNSTABLE4 "The only guarantees ... will not destroy any data without changing the value of writeverf and ... will not commit ... at a level less than that requested" | M | S | A | `writeback.rs:359-375` UNSTABLE only with a held witness and a non-detached inode, else falls back to FILE_SYNC; `epoch.rs:45-86`, `volume.rs:322-331` | `writeback/tests.rs:424-465` witness and permit fallback; `epoch.rs:119-160` successive epochs; `verify/restart.py` `unstable()` lost-write cut. Process death only, host page cache survives (verify/restart.md "Loss of uncommitted writes") | y | - | covered for process loss; host loss open (D-05) |
| W-06 | 18.32.3 Table 20: valid (stable, committed) pairs; "MAY commit at a stronger level"; "MUST commit at a level at least as high as that requested" (W-31) | M | S | A | `writeback.rs:376-390` returns committed in {0,2} only | `writeback/tests.rs:52-54` `ALLOWED.contains` on every WRITE issued by the unit tests (generated from the RFC table by `verify/duvet/audit.py`) | n | `committed_floor(requested,witness_ok,detached)` pure decision, currently inline in `write()`; candidate for a kernel beside `commit::select` | covered (pair); decision unproven |
| W-07 | 18.32.3 writeverf "MUST be unchanged during a single instance" | M | S | A | `volume.rs:322-331` immutable `verifier`; `writeback.rs:391` | `writeback/tests.rs:76-110` same verifier across clients, files, levels | n | - | covered: crates/glidenfs/src/volume/writeback/tests.rs::one_write_verifier_across_clients_files_and_stability_levels |
| W-08 | 18.32.3 writeverf "MUST be unique between instances of the NFSv4.1 server" | M | S | A | recovery mode `epoch.rs:45-86` counter XOR mask; ephemeral mode `volume.rs:331` `random()` 64 bits | `epoch.rs:119-160, 163-198` (recovery); ephemeral: none | n | counter monotonicity, see COMMIT pilot | covered: crates/glidenfs/src/volume/epoch.rs::every_attachment_reserves_a_distinct_decodable_verifier, a_kill_between_staging_and_publication_never_repeats_a_verifier, successive_reservations_survive_interrupted_staging (recovery mode; ephemeral random 64-bit accepted B-7) |
| W-09 | 18.32.3 "If the cookie changes, then the client MUST assume ... lost" | M | C | C | client | - | - | - | client-only |
| W-10 | 18.32.3 "Except when special stateids are used, the stateid ... represents a value returned from a previous byte-range LOCK or OPEN request or the stateid associated with a delegation" | - | S | A | `volume.rs:874-913` `fd()`: open table lookup, `lock_open` for lock stateids, delegation arm absent (none granted) | `data.rs:117-120, 183, 264` through `io()`; `verify/pynfs.tsv` OPEN30/OPEN31, CSID3, CSID4 (pynfs runs recorded in results.md) | n | `classify_stateid(seq,other)` -> {Anonymous, Bypass, Current, Regular, Invalid}: pure, candidate kernel | covered (open and lock stateids) |
| W-11 | 18.32.3 "The stateid identifies the associated owners ... to verify that the associated locks are still valid (e.g., have not been revoked)" | - | S | A | stateid not in `opens` or `locks` -> BAD_STATEID (10025) `volume.rs:895-902`; revoked state is deleted, never kept (no ADMIN_REVOKED, see RV-03) | `data.rs:158` closed state returns BAD_STATE | n | - | covered |
| W-12 | 18.32.3 anonymous (all zero) stateid "MAY allow the WRITE to be serviced subject to mandatory byte-range locks or the current share deny modes" | MAY | S | A | `volume.rs:879-893` anonymous: share deny check against every open on the node, byte-range locks advisory | `writeback/tests.rs:361-398` (deny write refuses anonymous write with 10012) | y | `anonymous_denied(deny_masks,access)` | covered (share deny); mandatory byte-range inapplicable (W-14) |
| W-13 | 18.32.3 all-ones stateid "MUST NOT allow the WRITE operation to bypass locking checks ... treated as if all bits zero" | M | S | A | `volume.rs:879-883` both special values take the same arm | none (anonymous arm tested above, all-ones not) | y | same as W-12 | covered: `stateid_kind_by_access_mode_matrix` (`nfs/tests/volume/matrix.rs`), `crates/glidenfs/src/nfs/tests/volume/state.rs::anonymous_and_bypass_stateids_honour_an_opens_deny_mode` (all-ones WRITE behaves as anonymous at every deny mode) |
| W-14 | 18.32.4 "If mandatory byte-range locking is in effect ... MUST return NFS4ERR_LOCKED" | M | S | I | server implements advisory locks only; `volume/locks.rs` has no I/O hook; no mandatory-lock mode bit is honoured (grep for mandatory in `src/` finds none). §9.1.2 permits advisory ("When byte-range locks are advisory, they ... have no effect on READs or WRITEs") | n/a | y (Linux nfsd also advisory unless `-o mand`) | - | inapplicable |
| W-15 | 18.32.4 client LOCKED handling (try LOCK, then LOCKU) | S | C | C | client | - | - | - | client-only |
| W-16 | 18.32.4 "If the current filehandle is of type NF4DIR ... NFS4ERR_ISDIR ... symbolic link ... SYMLINK ... otherwise WRONG_TYPE" | M | S | A | anonymous stateid: `reopen()` `volume.rs:458-466` gives ISDIR/SYMLINK/WRONG_TYPE. Real open stateid on such a handle: node mismatch gives BAD_STATEID first (`volume.rs:903`). Pseudo-root: `Status(30)` ROFS at `volume.rs:876` | `data.rs` none for type errors; `read_and_write_on_the_pseudo_root_are_directory_errors` (`nfs/tests/volume/io.rs`) covers READ, WRITE and COMMIT | y | - | covered: pseudo-root (`read_and_write_on_the_pseudo_root_are_directory_errors`), real directory and symlink with the anonymous stateid and a valid open stateid of another file (`crates/glidenfs/src/nfs/tests/volume/io.rs::w_16_r_06_read_and_write_name_the_type_error_of_the_current_filehandle`). Reading: the RFC does not order the type error against stateid validation (8.2.4), so a foreign open stateid may get BAD_STATEID instead of ISDIR/SYMLINK (the code does); anonymous always gets the type error |
| W-17 | 18.32.4 "SHOULD NOT" change time_modified and change on zero count | S | S | A | `writeback.rs:348-350` returns before `write_at`; generation unchanged | `writeback/tests.rs:405-421` asserts change, mtime, size unchanged | n | - | covered |
| W-18 | 18.32.4 "Stable storage ... survives repeated power failures, hardware failures, repeated software crashes" | - | S | A | storage contract, see D-02 and D-05 | - | y | - | see COMMIT pilot, D rows Wire evidence: not wire-visible (power-failure survival; a process kill does not prove it). |
| W-19 | 18.32.4 "If the server is committing all WRITE requests to stable storage, then it SHOULD return FILE_SYNC4" | S | S | A | stable branch returns 2 (`writeback.rs:387`) | `writeback/tests.rs:459` | n | - | covered Wire evidence: not observable (conditional on the server committing every write); the observable half is W-03. |
| W-20 | 18.32.4 "Some implementations may return NOSPC instead of DQUOT" and Table 12 list (DQUOT, FBIG, NOSPC, IO) | MAY | S | A | `volume.rs:63-89` errno map: NOSPC 28, DQUOT 69, FBIG 27, ROFS 30; any other errno becomes IO (5) | none for WRITE; OPEN size path `check_size` `namespace.rs:114` has FBIG tests (protocol.md "Resizing files") | y | - | covered: `storage_errors_map_to_the_nfs_status_of_table_12` (NOSPC 28, DQUOT 69, FBIG 27, ROFS 30, IO 5), FBIG at the size limit `write_beyond_the_maximum_file_size_is_fbig` Wire evidence: FBIG at the size limit and an error set on every WRITE result (RFC Table 12 list); the NOSPC, DQUOT and IO mapping stays on the unit test (needs a full or failing device). |
| W-21 | 15.2 WRITE offset beyond max file size: FBIG; the server never compares `offset+len` with `max_file_size` (`volume.rs:228`, `attrs.rs:6`); the kernel decides. Offsets above `i64::MAX` reach `pwrite` as a negative offset and return EINVAL | - | S | A | `writeback.rs:352` `fd.write_at(bytes, offset)` | none | y | `write_extent_ok(offset,len,max)` pure | fixed: `write_beyond_the_maximum_file_size_is_fbig` |
| W-22 | 18.32.4 delegation conflict "those delegations MUST be recalled" | M | S | I | no delegation is granted (OPEN returns type NONE, `volume.rs:863-870`) | `verify/protocol.md` "Optional operation refusals" | n | - | inapplicable |
| W-23 | 18.32.1 `stable_how4` valid values 0..2; invalid enum is BADXDR (§15.1.1.1) | M | S | A | `writeback.rs:338-341` | `verify/protocol.md` "WRITE inputs to COMMIT": BADXDR for 3 and 0xffffffff on both peers | n | - | covered: `w_23_a_write_with_an_undefined_stable_how_is_badxdr_and_changes_nothing` (`nfs/tests/volume/io.rs`) |
| W-24 | 18.32.1 `data<>` with no XDR bound; server accepts at most 65,536 bytes and returns BADXDR above that | - | S | A | `writeback.rs:342`; attrs `maxwrite` = 65,536 (`attrs.rs:296`) | none | y | - | fixed: `crates/glidenfs/src/nfs/tests/volume/io.rs::w_24_a_write_above_the_advertised_maximum_is_a_short_write` |
| W-25 | 18.32.3 "On success, the current filehandle retains its value" | M | S | A | `volume.rs:535-657` WRITE does not call `set`, state stays | `writeback/tests.rs:203-300` is for COMMIT; WRITE: `verify/protocol.md` "WRITE inputs to COMMIT" follows the same handle into COMMIT | n | - | covered in-process: `crates/glidenfs/src/nfs/tests/volume/io.rs::w_25_a_successful_write_leaves_the_current_filehandle_unchanged` |
| W-26 | 18.32.3 "The server MAY write fewer bytes" after a partial failure plus client retry (NFS4ERR_IO only if nothing written) | S | S | A | same as W-01 | none | y | - | covered: `rlimit_fsize_fails_the_write_and_keeps_the_process` (partial write returns the count; nothing written returns FBIG, not a count) Wire evidence: not wire-visible (needs RLIMIT_FSIZE on the server process). |
| W-27 | 8.4 / 8.4.2.1 WRITE during grace: "must reject READ and WRITE operations ... with NFS4ERR_GRACE, unless it can guarantee that these may be done safely" | M | S | A | `volume.rs:545-546` WRITE and READ call `ordinary_io()` `grace.rs:271-279`: GRACE while `waiting` and `pending` non-empty, IO if the recovery book failed | `grace.rs:359-371` (`ordinary_io` is GRACE then Ok); `verify/restart.py` edges `open`, `read` (premature OPEN and READ refused); REBT2 to 4 | y | covered by `grace::admit` plus a `serves_io(waiting,pending)` predicate | covered Updated: I/O under an open or lock stateid reclaimed in this instance runs in grace (RFC 8881 §8.4.2.1 "unless it can guarantee that these may be done safely"): `grace::io`, `io_under_a_reclaimed_open_runs_while_another_client_has_not_reclaimed`, model `grace-sleeper` |
| W-28 | 18.32.3 / §9.1.2 WRITE-type operation with a read-only access mode "MUST return NFS4ERR_OPENMODE" | M | S | A | `volume.rs:910-912` (`open.access & access == 0`) and `locks.rs:283` for lock stateids | `data.rs:183, 193, 239, 264` (WRITE on READ open; READ on WRITE open); wire SETATTR OPENMODE `crates/verify/src/wire/conformance.rs:459` | n | - | covered |
| W-29 | 15.1.8.4 LOCKED for share reservation conflicts | M | S | A | `volume.rs:884-890` (anonymous only, real stateids cannot conflict by construction) | `writeback/tests.rs:395` | y | - | covered (anonymous); real-stateid case unreachable, see section 4 note 3 |
| W-30 | 18.32.3 "committed" metadata: WRITE past EOF extends size; change/time_modify updated | - | S | A | kernel `pwrite`; server derives attributes from the inode | `verify/protocol.md` "Resizing files" (SETATTR). WRITE extension: `writeback/tests.rs` writes at offset 0 only; `crates/verify` Hegel overlap test (`methodology.md#overlapping-write-visibility`) reads bytes | y | - | covered: `write_past_eof_extends_zero_fills_and_bumps_change` (size, zero-filled hole, change differs at all three stability levels) |
| W-31 | 18.32.3 "The server MUST commit the data at a level at least as high as that requested" (erratum 6308) | M | S | A | `writeback.rs` `write()` replies with the level asked for or FILE_SYNC4 | `crates/glidenfs/src/volume/writeback/tests.rs::one_write_verifier_across_clients_files_and_stability_levels` asks each level and `write_reply` rejects a weaker answer; wire: `verify/evidence/io-recovery.toml` W-06 `res.WRITE.committed >= req.WRITE.stable` | n | - | covered |

### 2.2 READ (§18.22)

| id | RFC and quote | Kw | P | Disp | Production path | Existing independent check | Cmp | Proof candidate | Status |
|---|---|---|---|---|---|---|---|---|---|
| R-01 | 18.22.3 "If offset is greater than or equal to the size of the file, the status NFS4_OK is returned with a data length set to zero and eof is set to TRUE" | M | S | A | `volume.rs:951-953` `eof = offset+n >= len` (len read after the data) | none (no READ-at-or-past-EOF test in unit tests; conformance reads in `crates/verify` check bytes and EOF in `restart.py` and `unstable.py`) | n | `read_eof(offset,n,len)` one-line kernel | covered: `read_offset_count_and_eof_table` (found the bug in section 3b: offsets above i64::MAX, fixed) |
| R-02 | 18.22.3 "The READ is subject to access permissions checking" | M | S | A | anonymous: `reopen()` kernel open as the server identity (`volume.rs:458`); stateid: permission fixed at OPEN | identity lane | y | - | covered: real file owners: a READ under a stateid is checked by `crates/kernels/src/io_check.rs`, one without by an open as the caller; `verify/owners/sweep.py` ("without the group the same stateid reads nothing", "a chmod is seen by the next read") (run as root by `verify/owners/gate.sh`, not by the main check). Cross-tenant half: `crates/glidenfs/tests/properties/tenants.rs::tenant_a_handles_and_sessions_mean_nothing_on_tenant_b`. Wire evidence: needs a second principal. |
| R-03 | 18.22.3 count zero "succeeds and returns zero bytes ... subject to access permissions checking" | M | S | A | `volume.rs:936-952`: `count==0` path still runs `fd()`; `n=0`, `eof = offset>=len` | none | n | - | covered: `read_offset_count_and_eof_table` (count 0 at every offset) |
| R-04 | 18.22.3 "The server may choose to return fewer bytes than specified" | MAY | S | A | `volume.rs:938-941` caps at 65,536 and at the negotiated reply budget | `verify/protocol.md` "reply size"/`commit_budget` family is COMMIT; READ budget: none | y | - | covered: `read_is_capped_by_the_wire_and_the_reply_budget` (65,536 cap; reply fits every budget, eof FALSE on a short read) |
| R-05 | 18.22.3 eof "TRUE" when offset+count equals or exceeds size, "otherwise FALSE"; empty file always TRUE | M | S | A | `volume.rs:951-952` | none | n | `read_eof` | covered: `read_offset_count_and_eof_table` (4 sizes x 8 offsets x 7 counts x both special stateids) |
| R-06 | 18.22.3 ISDIR, SYMLINK, WRONG_TYPE by object type | M | S | A | anonymous: `reopen()` `volume.rs:458-466`. Pseudo-root: `Status(30)` ROFS, not in the READ error list (Table 12 READ row has no ROFS) | none | y | - | covered: pseudo-root and real directory/symlink, anonymous and foreign open stateid (`crates/glidenfs/src/nfs/tests/volume/io.rs::w_16_r_06_read_and_write_name_the_type_error_of_the_current_filehandle`; ordering reading in W-16) |
| R-07 | 18.22.3 special stateid zero "MAY allow the READ ... subject to mandatory byte-range locks or the current share deny modes" | MAY | S | A | `volume.rs:879-893` | `writeback/tests.rs:395` covers WRITE; READ against `deny=1`: none | y | `anonymous_denied` | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::anonymous_and_bypass_stateids_honour_an_opens_deny_mode` (anonymous READ with deny READ is LOCKED, Table 12) |
| R-08 | 18.22.3 all-ones stateid "MAY allow READ operations to bypass locking checks" | MAY | S | A | not bypassed; treated as anonymous (`volume.rs:879-883`) | none | y | - | covered: same test; all-ones READ equals anonymous or bypasses, both lawful (MAY) |
| R-09 | 18.22.4 "If mandatory byte-range locking is in effect ... WRITE_LT locked by an owner not associated with the stateid ... LOCKED" | M | S | I | advisory locking only, see W-14 | - | y | - | inapplicable |
| R-10 | §9.1.2 READ with write-only open "may perform the corresponding check ... or may choose to allow"; if allowed "MUST still check for locks that conflict" | MAY | S | A | server enforces: `volume.rs:910-912` returns OPENMODE for READ on a WRITE-only open | `data.rs:264` (`3 ^ access`, access 2: READ refused), `verify/protocol.md` created_descriptors | y (Linux nfsd allows; Linux client does read-modify-write on write-only opens) | - | covered; compare Linux client behaviour with a write-only open and a partial-page write |
| R-11 | 18.22.4 delegation conflict | M | S | I | none granted | - | n | - | inapplicable |
| R-12 | §9.1.2 stateid validity (BAD_STATEID, OLD_STATEID, EXPIRED, ADMIN_REVOKED) | M | S | A | `state.rs:40-50` `check()`: other mismatch BAD_STATEID, older seq OLD_STATEID, newer BAD_STATEID | `state.rs:175-185` (wrap and zero), `data.rs:158` | n | `StateId::check` is already pure; Verus candidate | covered (BAD, OLD); EXPIRED/ADMIN_REVOKED inapplicable (RV-03) |
| R-13 | 16.2.3.1.2 current stateid special value (seq 1, other 0) with no current state | M | S | A | `state.rs:88-99` | `verify/pynfs.tsv` CSID1 to CSID10 (all), see results.md | n | - | covered (pynfs) |
| R-14 | READ with the stateid of a different client | M | S | A | `volume.rs:903-905` returns BAD_STATEID | `data.rs:155-161`; `restart.py --deep` first client BAD_STATEID with second's state | n | - | covered |
| R-15 | 8.4.2.1 READ in grace | M | S | A | see W-27 | `restart.py edges read` | y | - | covered |

### 2.3 SETATTR size as it affects data (§18.30, §9.1.2)

| id | RFC and quote | Kw | P | Disp | Production path | Existing independent check | Cmp | Proof candidate | Status |
|---|---|---|---|---|---|---|---|---|---|
| S-01 | §9.1.2 "WRITE-type operations (i.e., WRITEs and SETATTRs that set size) ... MUST verify that the access mode allows writing and MUST return NFS4ERR_OPENMODE" | M | S | A | `namespace.rs:261` `self.fd(&mut state, 2)` | `crates/verify/src/wire/conformance.rs:459` "SETATTR on read-only OPEN" expects 10038 | n | - | covered |
| S-02 | 18.30.3 size beyond max: FBIG; shrinking data truncates; sizes need the stateid special rules | M | S | A | `namespace.rs:225` `check_size`, `namespace.rs:264-267` `set_len` under barrier | `verify/protocol.md` "Resizing files" wire sequence (`conformance/resize.rs`) | y | - | covered (sequential only). Wire evidence (`verify/evidence/io-recovery.toml`): the FBIG half only; shrinking is not recorded because the paired fixture file must stay byte-identical |
| S-03 | 18.30.3 SETATTR size on non-regular file | M | S | A | `namespace.rs:219-221` WRONG_TYPE for any non-regular | `protocol.md` "Resizing files" (Linux differs, GlideNFS in list) | y | - | covered |
| S-04 | 18.30.3 size change and uncommitted data: "SETATTR ... WRITE-type" durability | - | S | A | `namespace.rs:268, 299-307` `barrier()` drains UNSTABLE witness first, then truncate, then `fsync` | `writeback/tests.rs:626-650` (unlink drain); truncate ordering test: none | n | - | covered: `truncate_after_unstable_write_keeps_the_prefix_and_the_verifier` |
| S-05 | SETATTR size with the all-ones or zero stateid and a share deny | M | S | A | `volume.rs:879-893` (same path, via `fd(access=2)`) | `data.rs`: none; `anonymous_io_excludes_a_new_deny...` tests the other direction | y | `anonymous_denied` | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::anonymous_and_bypass_stateids_honour_an_opens_deny_mode` (size SETATTR with both specials under every deny) and the access-mode matrix (OPENMODE) |
| S-06 | 18.30.4 SETATTR size/mode/time with grace: SETATTR is gated | M | S | A | `volume.rs:545` op 34 | none | y | - | covered (`nfs/tests/volume/reclaim.rs`): `read_write_and_size_setattr_wait_for_the_grace_period` (GRACE until every pending client completes) |

### 2.4 Durability (storage path)

| id | RFC and quote | Kw | P | Disp | Production path | Existing independent check | Cmp | Proof candidate | Status |
|---|---|---|---|---|---|---|---|---|---|
| D-01 | FILE_SYNC4 and DATA_SYNC4 reach stable storage before the reply | M | S | A | `fsync(2)` on the open descriptor (`File::sync_all`, `writeback.rs:62`); parent directory fsync only on create/link paths (`volume.rs` OPEN create `sync_parent`) | COMMIT pilot: 18 storage trials (`linux/persistent.md#commit-range-recovery`) | y | - | see COMMIT pilot Wire evidence: not wire-visible (only visible after power loss). |
| D-02 | Stable storage "survives repeated power failures" | - | S | A | rests on three unasserted facts: ext4 mounted with barriers, the block device honours FLUSH/FUA, GlideFS NBD FLUSH waits for WAL+data sync (`persistent.md` "Scope and recovery contract", GlideFS rev 457387d7). The server checks only `f_type == ext4` (`src/volume/recovery.rs:72`, `attrs.rs:7`) and never reads mount options | `verify/linux/persistent.sh` crash-same passes; crash-fresh returns zeros (documented) | y | - | closed (decision): accepted storage-contract assumption; a disabled flush (`nobarrier`/`barrier=0`) is refused at start (`volume/storage.rs`); a device that lies about FLUSH is outside RFC 8881 §18.32.4 Wire evidence: not wire-visible (power-failure survival). |
| D-03 | Failure of a sync must not return success under the same verifier | M | S | A | `writeback.rs:69-79` `finish_sync` sets the sticky `failed` flag; fresh WRITE/READ/COMMIT/OPEN return IO | `writeback/tests.rs:467-505, 595-625, 838-889` | y | `commit::storage_error` kernel (existing) | covered: crates/glidenfs/src/volume/writeback/tests.rs::stable_write_reports_an_older_witness_failure_before_commit, first_commit_barrier_failure_reports_io, failed_commit_fences_the_next_batch_without_losing_its_descriptor; crates/kernels/tests/commit.rs::storage_failures_stay_within_commit_errors Wire evidence: not wire-visible (needs a failing fsync, covered by unit tests on a failing device). |
| D-04 | Loss of uncommitted data changes writeverf | M | S | A | `epoch.rs:45-86` | `epoch.rs` tests; `restart.py unstable`, `unstable.py` | y | - | covered: crates/glidenfs/src/volume/epoch.rs::every_attachment_reserves_a_distinct_decodable_verifier + volume/writeback/tests.rs::fenced_export_returns_no_verifier_from_any_write_or_commit (loss without restart fails closed, accepted); host-power half is D-05 (block-level power cut: D-10 to D-16) |
| D-05 | Host (power) loss between an UNSTABLE reply and COMMIT changes the verifier on the next start | M | S | A | next attach reserves a new epoch before serving (`volume.rs:322-331`) | `restart_mount.py --crash-vm`, `linux/persistent.md` double crash; process death only for page-cache loss (`restart.md` "Loss of uncommitted writes") | y | - | closed (decision, lead 2026-12-20, `protocol.md` "Loss without restart"): in-place loss (storage lost, process alive) is fail-closed. `finish_sync` fences the export permanently; every WRITE and COMMIT then returns NFS4ERR_IO and no verifier is returned, so the old verifier is never confirmed and a stricter changed-value reading would need an in-place recovery path the export deliberately lacks (a new attach is the recovery). Tests: `writeback/tests.rs::fenced_export_returns_no_verifier_from_any_write_or_commit`, `nfs/tests.rs::cached_commit_survives_export_fence_but_fresh_commit_reports_io`; restart half by `restart_mount.py --crash-vm`; lost write cache at every flush boundary by `verify/powercut` (D-10 to D-16) Wire evidence: not wire-visible (host power loss; a process kill keeps the page cache). |
| D-06 | Ephemeral mode verifier unique per instance | M | S | A | `volume.rs:331` `random()` 64 bits; no persistence | none | n | - | accepted (B-7), lead decision 2026-12-20 Wire evidence: not wired (the fixture runs recovery mode, not ephemeral). |
| D-07 | Export root on non-durable storage | M | S | A | recovery mode requires ext4 (`recovery.rs:72`). Ephemeral mode accepts any filesystem: on tmpfs `fsync` is a no-op yet WRITE replies FILE_SYNC4 | `verify/restart.py --ephemeral` runs under `/dev/shm` by design | y | - | covered: crates/glidenfs/src/volume/storage.rs::memory_filesystems_are_refused, a_real_tmpfs_directory_is_refused (recovery exports); ephemeral mode is fixture-only Wire evidence: not wire-visible (launch-time refusal). |
| D-08 | Failed `fsync` on the shared compatible-owner descriptor consumes the errseq for a different writer | - | S | A | `data.rs:46-48` shared `Descriptor`; independent witness (`writeback.rs:112-122`) keeps its own cursor | `writeback/tests.rs:467-505` older witness failure reaches the stable writer; cross-owner shared-descriptor consumption test: none | y | - | covered: `nfs/tests/storage.rs::a_failed_flush_never_commits_for_either_of_two_owners` (through COMPOUND) on `Ext4::on_small_backing` (ext4 loop image on a full tmpfs: real EIO at writeback, no device-mapper). Two compatible owners share one descriptor; both write, then each COMMITs: neither may be told the data is stable under the old verifier (§18.3.3). Mutant: removing the `failed` fence in `writeback::finish_sync` makes the second owner's COMMIT succeed and the test red Wire evidence: not wire-visible (needs a failing fsync). |
| D-09 | Server shutdown drains witnesses, exits unsuccessfully on failure | S | S | A | `writeback.rs:262-284` | `writeback/tests.rs:595-625` | n | - | covered Wire evidence: not wire-visible (shutdown exit status). |
| D-10 | 18.32.3 FILE_SYNC4 / DATA_SYNC4 "MUST commit ... to stable storage before returning", checked against a lost write cache | M | S | A | `writeback.rs:394-397` `sync` (fsync) before the reply; file create `creation.rs:167,183` | `verify/powercut/powercut.py` cuts the block device at every FLUSH, FUA and acknowledged-op boundary (dm-log-writes: whatever was not flushed is lost) and compares contents and size with every acknowledged FILE_SYNC and DATA_SYNC write, including a hole write and sub-page writes. Also FILE_SYNC and DATA_SYNC writes on files with pending UNSTABLE data (the stable bytes are exact, earlier UNSTABLE bytes optional). Flush mutants `powercut_sync_noop`, `powercut_filesync_write_nosync`, `powercut_filesync_sync_before_write` red; claim mutant `powercut_filesync_lie` red | y | - | covered: `verify/powercut` (results.md "Power-loss durability"); no drive firmware lying about FLUSH or FUA, no torn sector Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |
| D-11 | 18.3.3 COMMIT "forces or flushes" the range to stable storage before the reply | M | S | A | `writeback.rs:209` `sync_batch`, `:238` covered ranges, `:332,:402` verifier after the sync | `verify/powercut/powercut.py`: UNSTABLE writes then whole-file and range COMMIT, cut at every boundary; the acknowledged range must be present, bytes outside it may be lost. Mutant `powercut_commit_nosync` (flush class) red | y | - | covered: `verify/powercut`, same limits as D-10 Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |
| D-12 | 18.32.3 UNSTABLE4 data with no COMMIT may be lost; the verifier MUST differ after the restart | M | S | A | `epoch.rs` reserve before READY; UNSTABLE stays in `fu` of the workload | `verify/powercut/powercut.py`: after every cut (exact and unflushed-subset images) the image is remounted, GlideNFS restarted and COMMIT must return a verifier other than the first run's (and, after a second power failure, other than both earlier ones); surviving bytes must be a legal page mixture. Mutant `powercut_verifier_static` (claim class, not a flush) red | y | - | covered: `verify/powercut` on every checked cut image (exact cuts and variants, all restarted over NFS); D-05 in-place loss stays a decision Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |
| D-13 | 18.16.4 EXCLUSIVE4_1 verifier "MUST be stored in stable storage" so a retransmission after a restart succeeds | M | S | A | `creation.rs` stages the xattr before the rename | `verify/powercut/powercut.py`: every cut after the acknowledged exclusive create restarts the server and retransmits the same verifier on a new session after RECLAIM_COMPLETE; it must succeed. Mutant `powercut_excl_verifier_lost` (claim class, not a flush) red (NFS4ERR_EXIST) | y | - | covered: `verify/powercut` Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |
| D-14 | 18.26.3 RENAME "required to be atomic to the client": after a power cut the name is at the source or at the target, never both or neither | M | S | A | `namespace.rs:614-616,659` both parents synced before the reply | `verify/powercut/powercut.py`: rename over an existing file, across directories and of a directory; the cut image must hold exactly the acknowledged state or the in-flight state. Mutant `powercut_rename_nosync` red | y | - | covered: `verify/powercut`; atomicity is checked at block-prefix granularity Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |
| D-15 | CREATE, REMOVE, LINK, SYMLINK, SETATTR size: the RFC has no durability sentence for these; GlideNFS syncs the parent (or the file) before the reply | - | S | A | `open.rs:382-384`, `namespace.rs:476,522,614-616,659` | `verify/powercut/powercut.py` holds an acknowledged one to the policy that nothing acknowledged is lost: an acknowledged create, remove, link or size is present in every cut image after its reply. Flush mutants `powercut_open_create_nosync`, `powercut_remove_nosync`, `powercut_setsize_nosync`, `powercut_create_parent_nosync`, `powercut_link_nosync` red | y | - | covered as policy (not an RFC obligation): `verify/powercut` Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |
| D-16 | 18.32.4 stable storage survives repeated power failures | - | S | A | epoch publication `durable.rs:56-92` (temp, fsync, rename, directory fsync) | `verify/powercut/powercut.py` generation 2: restart from the first run's final durable image, write UNSTABLE, FILE_SYNC and COMMIT, and cut that log too, including inside the epoch publication; every cut must restart. Fault `powercut_record_nosync` (a record published without its contents synced) red | y | - | covered: `verify/powercut`; one second failure, not an arbitrary number Wire evidence: not wire-visible (needs a lost write cache; verified by the block-level power cut). |

### 2.5 Recovery (§8.4 and §18.51)

| id | RFC and quote | Kw | P | Disp | Production path | Existing independent check | Cmp | Proof candidate | Status |
|---|---|---|---|---|---|---|---|---|---|
| G-01 | 8.4.2.1 "the server must maintain in stable storage a list [of] clients that may have such locks" | M | S | A | `grace.rs:19-215`, `snapshot.rs:34-97`, keyed BLAKE3 over `co_ownerid`; atomic temp+rename+dir fsync (`durable.rs:56-76`) | `snapshot.rs` tests; `grace.rs:352-575`; `volume/grace/tests/stateright.rs` 2,048 histories | y | `grace::{completion,admit}` (Verus, `crates/kernels/src/grace.rs`) | covered |
| G-02 | 8.4.3 mandatory strategy: "Reject all reclaims with NFS4ERR_NO_GRACE" or "Record sufficient state ... all known edge conditions" | M | S | A | default listener: `grant()` with `grace == None` returns NO_GRACE for every reclaim (`grace.rs:294-297`); recovery mode: strategy 2 | `restart.py --ephemeral`; `edges`, `expiry`; REBT4a to c | y | - | covered (default); recovery see G-05, G-06 |
| G-03 | 8.4.3 stable record of "the co_ownerid" per client | S | S | A | `grace.rs:58-68` hash(co_ownerid) first 24 bytes, verifier in last 8 | `snapshot.rs` validate/dup tests | y | - | covered Wire evidence: not wire-visible (representation of the stable record; its effect is G-01, wired). |
| G-04 | 8.4.1 a new verifier "signifies the client's new instantiation and subsequent loss ... the server is free to release all locks" | M | S | A | `session.rs:299-303` `confirm` then `release_clients(old)`; `grace.rs:193-203` drops the older record with the same owner prefix, also from `pending` | `restart.py edges changed-verifier` | y | - | covered |
| G-05 | 8.4.3 edge condition 1 (lease expiry, conflicting lock by B, restart, A reclaims): record "the client's lease expired ... server must reject a reclaim from client A with NFS4ERR_NO_GRACE" | M | S | A | `lease.rs:83` `withdraw` (durable removal) runs before `release_clients` (line 89) and before any later grant: expiry detection is forced ahead of OPEN/LOCK/LOCKT in `nfs.rs:196` and on every SEQUENCE in `lease.rs:98-110`; a persist failure leaves the client undisposed and fails the call (IO) | `restart.py expiry` (late reclaim after second crash gets NO_GRACE); `lifecycle.rs:1213` `failed_withdrawal_keeps_expired_sessions_out_of_admission`; Stateright "expiry before, between or after" | y | publish-order is not in the kernel: model transition `expire -> withdraw -> grant` against the real functions (existing model covers admission, not the lease scan) | FIXED: a conflicting LOCK/OPEN/anonymous I/O deletes the loser's record durably and ends the whole client before anything is granted (`holding/conflict.rs`; model `no state lost without a record`; wirefx `g_05`). Was: covered (serial); crash between B's grant and A's withdrawal cannot occur because withdraw precedes grant; interleaved threads unproven; RED over the wire (branch tests/wirefx-red, g_05): after B is granted the lock A held, A reclaims its OPEN and then its LOCK, because a courtesy revocation never withdraws the record; the unit test simulated the withdrawal Wire evidence: io-recovery.toml case io_recovery_edges; Linux answers RECLAIM_BAD (10034) where the RFC requires NO_GRACE (declared deviation). |
| G-06 | 8.4.3 edge condition 2 (reclaims incomplete when grace ends, B locks, restart, A reclaims): record "had not completed its reclaims at the time at which the grace period ended" | M | S | A | `grace.rs:85-103` `enter`: at deadline every remaining pending record is removed and the snapshot republished before the first new grant; `finish_if_empty` | `grace.rs:541-555`; `restart.py expiry`; REBT5 | y | - | covered; wire: crates/glidenfs/tests/wirefx/grace.rs::g_06_a_client_that_had_not_finished_reclaiming_when_grace_ended_cannot_reclaim_later Wire evidence: io-recovery.toml case io_recovery_edges; Linux answers RECLAIM_BAD (10034) where the RFC requires NO_GRACE (declared deviation). |
| G-07 | 8.4.3 "In the event that ... unrecoverable damage or corruption to the information in stable storage ... the server MUST return NFS4ERR_NO_GRACE" | M | S | A | invalid or foreign-key snapshot stops startup (fail loud): `snapshot.rs:56-66`; missing snapshot authorizes none (`snapshot.rs:46-51`). Rollback to an older valid snapshot is undetected (MAC is not versioned) | `snapshot.rs` tests (damaged, truncated); rollback: none | y | - | covered (corruption); rollback: partial restore refused with a typed error (B-8, `epoch.rs` tests); whole-directory rollback is a documented operator assumption Wire evidence: not wire-visible (needs corrupted recovery files). |
| G-08 | 8.4.2.1 grace period "at least as long as the lease period for the previous server instantiation" | M | S | A | `grace.rs:117, 173-177` deadline = start + 90 s = lease; ends early only when every pending client completed or withdrew (permitted by 18.51.4 and "SHOULD NOT terminate before a time equal to the lease period"). Lease is a compile-time constant (`lease.rs:5`) | REBT5 (late reclaim at lease-5 s); `grace.rs:469-495` progress cap | y | deadline arithmetic in `Book::progress` is pure | covered; early end conflicts with the SHOULD NOT, justified by the stable list (see `verify/suite.md` REBT rows) Wire evidence: not wired (a timing sample at lease minus a margin cannot be made non-flaky on both peers). |
| G-09 | 8.4.2.1 non-reclaim lock requests in grace get GRACE | M | S | A | `volume.rs:691-693`: non-CLAIM_PREVIOUS OPEN before the client's own RECLAIM_COMPLETE is GRACE even outside any grace; `grace.rs:294-315` Wait for pending clients; LOCK via `locks.rs:241` | REBT2 to 4; `restart.py edges open, completed`; pynfs RECC3 | y | `admit` | covered |
| G-10 | 8.4.2.1 "NFS4ERR_GRACE must always be returned to clients attempting a non-reclaim lock request before doing their own global RECLAIM_COMPLETE" | M | S | A | OPEN gate above. A non-reclaim LOCK needs an OPEN stateid, which needs RECLAIM_COMPLETE: default mode (`grant()` `grace == None`) does not re-check, derived guard only | pynfs RECC3 (`testOpenBeforeRECC`) | y | - | covered (via OPEN), LOCK-only path derived; wire: crates/glidenfs/tests/wirefx/grace.rs::g_10_a_non_reclaim_lock_before_reclaim_complete_is_grace |
| G-11 | 8.4.2.1.1 "MUST NOT grant the reclaim if an equivalent non-reclaim request would not be granted ... due to access control or access conflict" | M | S | A | reclaim OPEN reuses the normal `reopen`, deny scan and `Scan` (`volume.rs:744-780`); reclaim LOCK reuses the conflict scan (`locks.rs:296-312`) | `restart.py` conflict observer; REBT; LOCK reclaim conflict vs OPEN: `lock_retirement.rs`, none for reclaim conflict specifically | y | - | covered (normal conflict); permission arm identity lane; wire: crates/glidenfs/tests/wirefx/grace.rs::g_11_a_reclaim_open_that_conflicts_on_share_deny_is_not_granted |
| G-12 | 8.4.2.1.1 / §15.1.9: reclaim conflict is NFS4ERR_RECLAIM_CONFLICT | - | S | A | OPEN returns SHARE_DENIED (10015, `volume.rs:777`), LOCK returns DENIED (10010, `locks.rs:311`), RECLAIM_CONFLICT (10035) never emitted | none | y | - | covered: LOCK `a_lock_reclaim_that_conflicts_with_a_reclaimed_lock_is_reclaim_conflict` (5ba5663); OPEN fixed (`nfs/tests/volume/reclaim.rs`), `an_open_reclaim_that_conflicts_with_a_reclaimed_open_is_reclaim_conflict` (section 3b) Wire evidence: io-recovery.toml case io_recovery_conflict; Linux answers DENIED where the RFC names RECLAIM_CONFLICT (declared deviation). |
| G-13 | §15.1.9.4 RECLAIM_BAD "does not match the server's state consistency checks" | MAY | S | A | OPEN CLAIM_PREVIOUS carrying a delegation type is RECLAIM_BAD (`volume.rs:698-700`); the server grants none, so any claimed delegation is a state the client never held | none | y | - | covered (`nfs/tests/volume/reclaim.rs`): `claiming_a_delegation_never_granted_is_reclaim_bad` (types 1 and 2 RECLAIM_BAD, undefined value BADXDR; fixed, section 3b) |
| G-14 | 8.4.2.1.1 "Unless the server maintained a complete record ... the server has little choice but to trust the client" | - | S | A | eligibility is per client incarnation, not per file or range. An Eligible client can reclaim any file in the export that does not conflict (`grace.rs:48-62`, `volume.rs:694`) even if it never held it or released it before the crash. The record stays Eligible after the last CLOSE | `restart.md` documents "assumption of honest reclaim requests"; none tests the over-reach | y | `completion` could demote to Participant when `has_state` is false | closed (decision B-2): eligibility is per client incarnation, as in Linux nfsd |
| G-15 | 18.51.3 "Once a RECLAIM_COMPLETE is done ... If these are attempted, will return NFS4ERR_NO_GRACE" | M | S | A | `grace.rs:48-62` `admit` NoGrace when `complete`; default mode NO_GRACE always | pynfs RECC2, REBT4 (documented in results.md: 11 reboot runs passed on both servers) | y | `admit` (proven) | covered |
| G-16 | 18.51.3 global form: current filehandle need not be set | M | S | A | `nfs.rs:219-231` | RECC1 | n | - | covered (pynfs; results.md has no standalone per-ID record, check at next recording) |
| G-17 | 18.51.3 one_fs TRUE: CFH required; non-migrating fs returns OK and is ignored | M | S | A | `nfs.rs:222-224` NOFILEHANDLE when absent; `session.rs:704-708` returns OK without state change | none (pynfs has no one_fs case) | y | - | covered: `crates/glidenfs/src/nfs/tests/lifecycle_wire.rs::cs_reclaim_complete_for_one_file_system_needs_a_filehandle_and_changes_nothing` |
| G-18 | 18.51.4 second global RECLAIM_COMPLETE returns COMPLETE_ALREADY; retry through the session cache does not | M | S | A | per-client flag `session.rs:269` shared by all the client's sessions; `grace.rs:250-253`; `session.rs:704-707` | RECC4, REBT4 "COMPLETE_ALREADY for RECLAIM_COMPLETE", `lifecycle.rs:358-363` | n | - | covered |
| G-19 | 18.51.3 "client MUST send RECLAIM_COMPLETE ... even if there are no locks to reclaim" | M | C | C | client | - | - | - | client-only |
| G-20 | 18.51.4 reclaim state is cleared when RECLAIM_COMPLETE is processed; the client "effectively acknowledges any locks not yet reclaimed as lost" | - | S | A | `grace.rs:240-269`: `previous` kept (Eligible stays Eligible, Participant stays Participant), pending removed | `grace.rs:382-402` | y | `completion` | covered |
| G-21 | 18.51.3 RECLAIM_COMPLETE records survive replacement: new client id (new verifier) must complete again | M | S | A | `session.rs:269` fresh `Arc<AtomicBool>` per client | `lifecycle.rs:358-363` | n | - | covered; wire: crates/glidenfs/tests/wirefx/grace.rs::g_21_a_replacement_client_must_send_its_own_reclaim_complete |
| G-22 | RECLAIM_COMPLETE persistence failure | - | S | A | `grace.rs:248-264`: persist failure maps to SERVERFAULT (10006) and no flag is set | `grace.rs:519-537` | n | - | covered Wire evidence: not wire-visible (needs persistence fault injection). |
| G-23 | Reclaim OPEN before grace starts or after deadline | M | S | A | `grace.rs:311` `deadline.get().ok_or(IO)` fail loud before `start_grace` | `grace.rs:497-517`, `grace.rs:540-555` | n | - | covered; wire: crates/glidenfs/tests/wirefx/grace.rs::g_23_a_reclaim_after_the_deadline_and_a_new_grant_is_no_grace |
| G-24 | Restart with record file at 1,024-client limit | - | S | A | `grace.rs:109` returns DELAY for new completions, records preserved | `grace.rs:497-517` | n | - | covered (liveness: DELAY until a lease expiry frees a record, no `kind = liveness` partner) Wire evidence: not wired (GlideNFS-specific limit, needs 1,024 clients). |
| G-25 | Recovery of byte-range locks reclaimed after an OPEN reclaim | M | S | A | `locks.rs:241-312` | `restart.py` (reclaim LOCK, exclusion until LOCKU), `restart_mount.py`, Kerberos variants | y | - | covered (one range per owner); partial lock reclaim and interrupted writes unmodelled (restart.md says so) |
| G-26 | Reclaim of a lock whose owner was not held | M | S | A | LOCK reclaim needs an OPEN stateid (reclaimed this boot) but not that the range was held: see G-14 | none | y | - | closed (decision B-2): same client granularity as G-14, as in Linux nfsd |
| G-27 | 8.4.2.1 "server SHOULD ... lock grace extension for progress": not required; GlideNFS extends up to 2 leases | - | S | A | `grace.rs:155-162` | `grace.rs:469-495`; REBT5 | n | `progress` is pure | covered; wire: crates/glidenfs/tests/wirefx/grace.rs::g_27_grace_lasts_a_lease_and_ends_however_much_progress_is_made Wire evidence: not wired (GlideNFS-specific extension, no RFC obligation). |
| G-28 | Recovery gating of READ and WRITE does not wait for the client's own RECLAIM_COMPLETE | - | S | A | `volume.rs:545-546`, `grace.rs:271-279`: only global pending state gates I/O; no I/O before the client's own completion is required by 8.4 | `restart.py edges read`; no test of a Participant client reading before its own completion once pending is empty | n | - | not an obligation: RFC 8881 8.4 requires no wait for the client's own RECLAIM_COMPLETE once no reclaim is pending; behavior recorded |

### 2.6 Sessions, client IDs and revocation across restart (§2.10.13, §8.4.2, §8.5)

| id | RFC and quote | Kw | P | Disp | Production path | Existing independent check | Cmp | Proof candidate | Status |
|---|---|---|---|---|---|---|---|---|---|
| SS-01 | 8.4 "associated with a now invalid client ID ... client will receive ... BADSESSION" | M | S | A | registry is memory-only; unknown session id returns BAD_SESSION (`session.rs:514-519`, `lease.rs:104`) | `restart.py` first step "old session must fail"; REBT2 to REBT5 check BADSESSION on stale sessions | y | - | covered |
| SS-02 | 8.4 "any attempt to attach a new session to that invalid client ID will result in NFS4ERR_STALE_CLIENTID" | M | S | A | `session.rs:263` CREATE_SESSION with unknown clientid returns STALE_CLIENT; DESTROY_CLIENTID `session.rs:560` | `restart.py` (reclaim after a new EXCHANGE_ID only); direct CREATE_SESSION on the old clientid after restart: none | y | - | covered: `crates/glidenfs/src/nfs/tests/session_rows.rs::ss_identifiers_of_a_previous_instance_are_stale_and_never_reused` (CREATE_SESSION on a stale client id is STALE_CLIENTID) |
| SS-03 | 8.4.2 (3) STALE_CLIENTID on operations that take a client id | M | S | A | same | `lifecycle.rs` (unit: unknown client) | y | - | covered: same test (DESTROY_CLIENTID STALE_CLIENTID, SEQUENCE session BADSESSION); wire: crates/glidenfs/tests/wirefx/session.rs::ss_03_after_a_restart_the_old_session_is_badsession_and_the_old_client_id_is_stale |
| SS-04 | client and session ids must not repeat across instances | - | S | A | `session.rs:196-216` random 64-bit clientid, random 128-bit session id (`session.rs:270`), not derived from a counter | none | y | - | covered: `crates/glidenfs/src/nfs/tests/session_rows.rs::ss_identifiers_of_a_previous_instance_are_stale_and_never_reused` (64 instances, distinct client and session ids; probabilistic by design) |
| SS-05 | DEADSESSION | M | S | I | `CREATE_SESSION4_FLAG_PERSIST` is never granted (`crates/kernels/src/session_replay.rs:39-49` `grant_flags` proves bit 0 clear), so there are no persistent sessions to be dead | proof exists | n | existing Verus | inapplicable |
| SS-06 | `eir_server_scope` stable across restarts so clients attempt reclaim (8.4.2.1) | M | S | A | recovery mode derives the 18-byte owner from the export identity (`server.rs:157-163`); default mode `session.rs:394` random per start (client must not reclaim, consistent with G-02) | `restart.py` reclaim run (same scope), ephemeral run (new scope) | y | - | covered |
| SS-07 | 8.4.2.1.1 final paragraph: record "the principal that established the client ID" when EXCHGID4_FLAG_BIND_PRINC_STATEID is set | S | S | I | flag is not offered (`session.rs:443-446` returns only CONFIRMED or NON_PNFS) | - | n | - | inapplicable |
| SS-08 | §18.35.4 / §2.4 EXCHANGE_ID with another principal for an existing client owner: NFS4ERR_CLID_INUSE | M | S | A | `session.rs:192-231` `exchange()` has no principal comparison at all, in memory or after restart | none | y | - | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_1_another_principal_cannot_replace_a_client_with_live_state (B-1, fixed c4f89e6) Wire evidence: needs a second principal (the decoder cannot read RPCSEC_GSS). |
| SS-09 | §8.5 first occasion of revocation is restart: STALE_CLIENTID as in SS-02 | M | S | A | see SS-02 | see SS-02 | y | - | covered: `crates/glidenfs/src/nfs/tests/session_rows.rs::ss_identifiers_of_a_previous_instance_are_stale_and_never_reused` |
| SS-10 | §8.4.3 server "may choose to invalidate the session and the associated client ID" at lease expiry: BADSESSION then STALE_CLIENTID | MAY | S | A | `lease.rs:50-95` removes sessions and clients, `release_clients` frees state | `lifecycle.rs:1213`; `restart.py expiry` | y | - | covered; wire: crates/glidenfs/tests/wirefx/session.rs::ss_10_an_invalidated_session_is_followed_by_a_stale_client_id |
| RV-01 | 8.4.3 expired lease state "MUST be revoked as necessary so as to avoid interfering with ... conflicting requests" | M | S | A | eager: expiry runs before every SEQUENCE admit and before OPEN, LOCK and LOCKT (`nfs.rs:196`, `lease.rs:98-110`) | `lifecycle.rs` (cross-the-deadline); lease profile (5 paired cases, `verify/suite.md`) | y | - | covered |
| RV-02 | 8.5 second and third occasions, SEQ4_STATUS_EXPIRED_* and per-stateid revocation | MAY | S | I | GlideNFS never revokes a subset: the whole client is dropped (RV-01), no administrative revocation of one stateid, no delegations or layouts; SEQUENCE never sets `SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED`, `ADMIN_REVOKED`, `DELEG_REVOKED`, `EXPIRED` (none appear in `src/`) | `verify/protocol.md` "Lease and callback state" | n | - | inapplicable |
| RV-03 | Tenant-wide termination: `.glidenfs-revoked` marker cuts an export | - | S | A | `server/revocation.rs`, `server/control.rs` | `verify/revocation.py`, `linux/revoke-*` | y | - | covered: crates/glidenfs/src/grant.rs::revoke_stops_admission_before_the_last_send_finishes + crates/glidenfs/src/session/callback/gss.rs::revoking_the_export_ends_its_callbacks; verify/revocation.py recording Wire evidence: not wired (GlideNFS-only operator control, no Linux counterpart). |
| RV-04 | 8.5 TEST_STATEID / FREE_STATEID for revoked sets | M | S | A | `state.rs:149-168` TEST_STATEID; FREE_STATEID in the state lane | state lane | n | - | covered: crates/glidenfs/src/nfs/tests/volume/state.rs::test_stateid_answers_each_stateid_in_order, free_stateid_* ; no revoked-state table exists so revoked sets are vacuous Wire evidence: not wired (vacuous without a revoked-state table; a lapsed client may be answered BADSESSION). |

## 3. Suspected bugs, ranked

### B-1 Client records are not bound to a principal (tenant isolation inside one export; recovery inherits it). Severity: security, bounded.

* Evidence: `src/session.rs:192-231` `Registry::exchange` finds the confirmed
  client by `co_ownerid` and verifier only; there is no credential in the
  registry or in the snapshot (`src/volume/grace.rs:58-68` hashes owner and
  verifier only). Same owner and same verifier returns the existing client id
  (`session.rs:203-209`). Same owner and a new verifier replaces it and calls
  `release_clients(old)` (`session.rs:299-303`) and durably deletes the earlier
  reclaim record (`grace.rs:193-203`).
* RFC: §18.35.4 case (existing confirmed client, different principal returns
  NFS4ERR_CLID_INUSE); §2.4 client ID ownership; §8.4.3 record is keyed by
  `co_ownerid` only because the caller is assumed authenticated.
* Reach: needs a second principal on the same export. Today an export has one
  AUTH_SYS identity or one granted Kerberos principal (`verify/protocol.md`
  "Full identity and authorization"), and exports have separate registries and
  snapshots (`restart.py --isolation`), so this is latent, not exploitable
  across tenants. It becomes real as soon as one export admits two principals
  (the next identity milestone) or two AUTH_SYS machines.
* Failing test sketch (derived from §18.35.4, valid once two principals can
  reach one export): principal P1 EXCHANGE_ID(owner O, verifier V1),
  CREATE_SESSION, OPEN file F, RECLAIM_COMPLETE. Principal P2 sends
  EXCHANGE_ID(owner O, verifier V1). Expect NFS4ERR_CLID_INUSE and P1's open
  still readable. Observed from code: P2 receives P1's client id, then
  CREATE_SESSION on it gives P2 sessions on P1's state. Variant: P2 sends
  EXCHANGE_ID(O, V2) then CREATE_SESSION: P1's open is released and, after a
  restart during grace, P1 gets NO_GRACE although it never rebooted.

### B-2 Reclaim authority is client-wide and survives the release of all state. Severity: state integrity (reclaim of state never held).

* Evidence: `crates/kernels/src/grace.rs:48-62` `admit` returns Reclaim when
  `pending && record == Eligible`, with no per-file or per-range term.
  `completion` (`:35-40`) keeps Eligible forever once granted. No path demotes
  a client whose last OPEN was CLOSEd (`src/volume.rs:915-933` `close` never
  calls the grace book).
* RFC: §8.4.2.1.1 accepts trusting an honest client, but "MUST NOT grant the
  reclaim if an equivalent non-reclaim request would not be granted". The
  conflict rule holds (G-11). What is missing is what 8.4.3 says the record is
  for: whether the client "may have locks".
* Failing test sketch (no RFC text forbids it, so this is a hardening
  recommendation with a derived test): client A OPENs X, CLOSEs X, keeps its
  lease. Client B holds a WRITE byte-range lock on Y (deny none). Restart.
  Before B reconnects, A sends OPEN CLAIM_PREVIOUS on Y with deny BOTH and
  LOCK reclaim over the range. Observed expectation from code: granted, and
  B's later reclaim returns SHARE_DENIED or DENIED (B silently loses its
  state to a client that held none). Expected after fix (demote
  Eligible to Participant when `has_state` becomes false and persist before
  replying to the last CLOSE or LOCKU): A's CLAIM_PREVIOUS on Y returns
  NO_GRACE and B reclaims.
* Recommendation: team-lead decision. Linux nfsd has the same client-level
  granularity, so this is parity, not a violation.

### B-3 READ and WRITE on the pseudo-root return NFS4ERR_ROFS (30), not NFS4ERR_ISDIR. Severity: protocol violation, low.

**Status: FIXED. `fd()` returns ISDIR (21) for the pseudo-root; this also covers size SETATTR (§18.30.4). Test `read_and_write_on_the_pseudo_root_are_directory_errors`.**

* Evidence: `src/volume.rs:874-878` `fd()` returns `Status(30)` for
  `Handle::Pseudo`. COMMIT handles the same case as ISDIR
  (`writeback.rs:303-305`, test at `writeback/tests.rs:341`).
* RFC: §18.22.3 "NFS4ERR_ISDIR is returned" for a directory; §18.32.4 "will
  return NFS4ERR_ISDIR". The READ row of Table 12 has no ROFS at all.
* Test sketch: PUTROOTFH; READ(anonymous, 0, 4096). Expect status 21. Observed:
  30. Repeat with WRITE (UNSTABLE, 4 bytes). Expect 21. A related ordering
  question (real OPEN stateid on a directory or symlink handle returns
  BAD_STATEID rather than ISDIR or SYMLINK, `volume.rs:903`) needs a Linux nfsd
  comparison before it is a bug.

### B-4 FILE_SYNC4 is replied without any check that the storage can be stable. Severity: silent data loss on misconfiguration.

**Status: FIXED for production (recovery) exports. `volume/storage.rs` `require_durable` runs before the ext4 check in `Index::load` and refuses tmpfs, ramfs and mounts with `nobarrier` or `barrier=0` (read from `/proc/self/mountinfo` for the export device) with a typed `NotDurable` error. Tests: `memory_filesystems_are_refused`, `disabled_flush_is_refused`, `options_are_read_per_device`, `a_real_tmpfs_directory_is_refused`. Ephemeral mode (any directory, FILE_SYNC4 on tmpfs) is not checked here: it stays a fixture and the isolation lane gates it behind the D6 cargo feature. A block device that ignores FLUSH is not detectable by the server.**

* Evidence: `src/volume/recovery.rs:72` requires ext4 only in recovery mode.
  Ephemeral mode (`src/volume.rs:292-298`) accepts any directory, including a
  tmpfs or an overlay, and `writeback.rs:62` `sync_all()` then returns success
  while nothing is durable. In recovery mode the mount options are never read,
  so `nobarrier` or a block device that ignores FLUSH still yields FILE_SYNC4
  (ARCHITECTURE.md: "Successful calls and matching readback do not establish
  end-to-end crash durability on the underlying block store").
* RFC: §18.32.3 "Any other behavior constitutes a protocol violation"; §18.32.4
  defines stable storage. Failure of the storage module is excluded, so the
  RFC does not require the server to detect a lying device, only not to
  claim durability the filesystem cannot give.
* Test sketch: start `glidenfs` (no `--recovery`) on a tmpfs export; write 4
  bytes FILE_SYNC4; observe reply committed==2. Expected from the RFC: either
  refuse to start for non-durable storage in any mode that is meant to serve
  stable writes, or reply UNSTABLE4 and a verifier that never claims
  persistence. Observed: committed==2.

### B-5 WRITE beyond the maximum file size is decided by the kernel, and an extreme offset becomes EINVAL. Severity: protocol, low; availability if RLIMIT_FSIZE is set.

**Status: FIXED. `extent_fits` in `writeback.rs` returns FBIG when `offset+len` overflows or exceeds `max_file_size`, before any pwrite; `main.rs` installs a no-op SIGXFSZ handler so RLIMIT_FSIZE fails the write (EFBIG maps to 27) instead of killing the process. Test `write_beyond_the_maximum_file_size_is_fbig` (the SIGXFSZ handler is tested in a child process: `rlimit_fsize_fails_the_write_and_keeps_the_process`).**

* Evidence: `writeback.rs:347-358` has no `offset+len <= max_file_size` check
  although `max_file_size` is held (`volume.rs:228`). An offset above
  `i64::MAX` reaches `pwrite` as a negative offset and returns EINVAL. The
  process does not ignore SIGXFSZ (`src/main.rs:6` registers only SIGINT and
  SIGTERM): with a finite RLIMIT_FSIZE a write crossing it kills every export
  in the process.
* RFC: Table 12 WRITE lists FBIG; §5.8.2.17 maxfilesize.
* Test sketch: WRITE at offset `maxfilesize` with 1 byte, expect FBIG (27);
  WRITE at offset 2^63 with 1 byte, expect FBIG; under `ulimit -f 1` write 2
  MiB in one open and require an NFS error, not process death.

### B-6 WRITE data above 65,536 bytes is rejected with BADXDR instead of a short write. Severity: protocol, low.

**Status: FIXED. The session caps ca_maxrequestsize at 69,632 (`session.rs:149`), so data in (65,536, ~69,000] reached the WRITE decoder. It is now cut to 65,536 and the short count returned (§18.32.3 MAY write fewer). Test `write_above_the_advertised_maximum_is_a_short_write`.**

* Evidence: `writeback.rs:342` `x.opaque(65536)`. `maxwrite` is advertised
  as 65,536 (`attrs.rs:296`), so a conforming client never sends more. A
  client that sends 128 KiB receives NFS4ERR_BADXDR for a well-formed XDR
  request, and the RFC allows the short write instead of an error.
* RFC: §18.32.3 "The server MAY write fewer bytes than requested"; §2.10.6.4
  size limits belong to REQ_TOO_BIG, not BADXDR.
* Test sketch: session with ca_maxrequestsize 1 MiB, WRITE 96 KiB. Expect
  either count 65,536 or REQ_TOO_BIG (per §2.10.6.4, never BADXDR). Linux
  nfsd comparison required.

### B-7 Ephemeral write verifier is a random 64-bit value. Severity: protocol, accepted risk.

**Status: ACCEPTED as is (2^-64 per restart pair); lead decision 2026-12-20.**

* Evidence: `volume.rs:331`. §18.32.3 "MUST be unique between instances".
  Recovery mode is a counter (`epoch.rs`). Probability 2^-64 per restart pair.
  Record as documented and accepted unless the lead wants a boot-time or
  persistent counter even for ephemeral exports.

### B-8 The client snapshot does not detect rollback. Severity: edge-condition hole under operator error.

**Status: FIXED (partial restore) and DOCUMENTED (whole-volume rollback). Each snapshot (`GNFSCL03`) carries the epoch of the instance that wrote it; the epoch record (`GNFSEP02`) carries a floor, the stamp the previous instance loaded. `epoch::bind` refuses a snapshot below the floor or not below the counter with the typed `Rollback` error; a missing snapshot still starts (authorizes none). Tests `a_snapshot_older_than_the_counters_floor_is_refused`, `a_restored_older_snapshot_file_is_refused_at_startup`. Residual: rolling back the whole volume directory (key, counter, snapshot together) needs a counter outside the volume, an operator action out of the server's reach; documented in `verify/restart.md` (Server contract) and `ARCHITECTURE.md`.**

* Evidence: `snapshot.rs:56-66` authenticates content only. A restored older
  valid snapshot can resurrect an Eligible record that edge condition 1 had
  removed. The epoch record has the same limit (`restart.md` "Server
  contract"). Not a conformance bug, a documented assumption; ranked here
  because the failure is silent (A reclaims a lock B has since modified).
* Test sketch: take snapshot S0 with A eligible; expire A and let B take and
  release the lock; restore S0; restart; A reclaims. Expected from §8.4.3:
  NO_GRACE. Observed (from code): granted.

### B-9 Reclaim conflicts return SHARE_DENIED or DENIED, never RECLAIM_CONFLICT. Severity: protocol, low.

**Status: LOCK FIXED in 5ba5663 (`locks.rs:340`, test `a_lock_reclaim_that_conflicts_with_a_reclaimed_lock_is_reclaim_conflict`); OPEN CLAIM_PREVIOUS conflict: see G-12.**

* Evidence: `volume.rs:777`, `locks.rs:311`; no occurrence of 10035 in `src/`.
  §15.1.9 and Table 12 list RECLAIM_CONFLICT for OPEN and LOCK. The text does
  not require it, so confirm with Linux nfsd (its reclaim error mapping is unverified here) before changing.

No suspected data-loss bug in the stable-write fast path was found on the
source read: a failed `fsync` sets the sticky failure flag before the error is
returned (`writeback.rs:69-79`), the witness descriptor is opened before the
first write so its error cursor predates the data, and the verifier changes on
every attach.

## 3b. Bugs found by gap tests

Found by the independent tests in `crates/glidenfs/src/volume/gaps.rs` and, since the wire conversion, `crates/glidenfs/src/nfs/tests/volume/reclaim.rs` (red on unfixed code, green after the fix):

* **READ at an offset above i64::MAX returned INVAL (22).** RFC 8881 18.22.3: an offset at or past the size is NFS4_OK, zero bytes, eof TRUE. The offset reached `pread` as a negative value. Fixed in `Files::read` (no `pread` for such an offset). Test `read_offset_count_and_eof_table`.
* **OPEN CLAIM_PREVIOUS colliding with another reclaimed share returned SHARE_DENIED (10015).** RFC 8881 15.1.9.5 and the OPEN error list give RECLAIM_CONFLICT (10035), as LOCK already returns. Fixed in `Files::open`. Test `an_open_reclaim_that_conflicts_with_a_reclaimed_open_is_reclaim_conflict`.
* **OPEN CLAIM_PREVIOUS with an undefined open_delegation_type4 (for example 99) returned RECLAIM_BAD.** An undefined XDR enum value is BADXDR (RFC 4506 4.3); types 1 to 3 stay RECLAIM_BAD (no delegation is ever granted). Fixed in `Files::open`. Test `claiming_a_delegation_never_granted_is_reclaim_bad`.
* B-5 SIGXFSZ handler: now `glidenfs::ignore_file_size_signal`, called from `main`. Tests `rlimit_fsize_fails_the_write_and_keeps_the_process` and its control `without_the_handler_rlimit_fsize_ends_the_process` (the child dies with signal 25 when the handler is missing).

## 4. Notes behind the table

1. Statuses are about independent checks only. The 11 REBT pynfs reboot cases
   and the RECC cases are recorded as passing on both servers in
   `verify/results.md` (lines 3443 to 3447, 4245 to 4250 and the correction at
   4094 to 4100), but the ids RECC1 to RECC4 are not named in the results
   there. Rows G-15, G-16 and G-18 are therefore marked covered on the basis
   of REBT4 (which names COMPLETE_ALREADY and NO_GRACE) and the unit test at
   `lifecycle.rs:358-363`. RECC1 and RECC2 need an explicit recorded run.
2. The grace book, `admit` and `completion` are the only pure kernels. Three
   more decisions in this lane are inline and should be extracted before they
   are modelled: the stable-level decision (W-06), the stateid classification
   plus anonymous share check (W-10, W-12, S-05), and the lease-scan to
   `withdraw` to grant ordering (G-05).
3. On W-29: a real stateid cannot see a share-deny conflict because OPEN
   already refused any combination that would deny it (`volume.rs:744-780`
   `Scan`, mutated only by OPEN and OPEN_DOWNGRADE). Verify that
   OPEN_DOWNGRADE cannot raise another owner's effective deny: the Hegel
   share-table check in `verify/share_table.py` is the owner.
4. Recovery assumptions to state alongside any verdict: single writer fenced
   (`restart.md`), 1,024 client records, lease 90 s fixed, early grace end
   only through the persistent list, no persistent sessions, no delegations.

## 5. Proposed batches

* Batch A, no VM, one unit-test file: B-3 pseudo-root READ/WRITE, W-16 type
  errors for READ and WRITE with anonymous stateids, R-01/R-03/R-05 EOF
  and zero-count READ, W-21 maxfilesize and offset 2^63, B-6 oversized WRITE.
  One fixture: a `Volume` with one file, calls through `Files::operation`
  (pattern at `writeback/tests.rs:23-60`).
* Batch B, wire-only recording against the existing Python or Rust wire
  client, one server start: R-07, R-08, S-05 (deny with zero and all-ones
  stateids for READ, WRITE, SETATTR size), W-13, G-17 (`one_fs` TRUE with and
  without a filehandle), SS-02/SS-03 (CREATE_SESSION on the pre-restart client
  id after one restart), G-13 (CLAIM_PREVIOUS with a delegation type). All
  need one restart and one client; extend `restart.py edges`.
* Batch C, paired Linux nfsd comparison, one restart with two clients: B-2
  (reclaim of never-held state), G-12 and B-9 (reclaim conflict code), G-26,
  W-16 ordering, R-10 write-only open, W-24 oversize WRITE. Share the
  existing two-client restart harness (`restart.py --isolation` shape).
* Batch D, storage, one disposable image: B-4 (tmpfs export reply level),
  D-08 (shared descriptor consuming errseq), S-04 (truncate drains pending
  UNSTABLE first), D-02 (barrier option). Share the delayed-writeback ext4
  fixture (`verify/linux/README.md#delayed-writeback`).
* Batch E, model: extend `volume/grace/tests/stateright.rs` to call
  `Sessions::expire` (G-05 interleaving with two clients), and extract the
  three kernels in note 2. Mutants: dropping `withdraw` before
  `release_clients`; `completion` returning Eligible for `has_state == false`;
  `admit` ignoring `complete`.
* Batch F, hardening (needs a lead decision): B-1 (principal binding in
  `Registry` and snapshot), B-2 (demote on last state release), B-8 (snapshot
  sequence number bound to the epoch counter), B-9 (RECLAIM_CONFLICT).

## 6. Counts

Machine-counted from the tables above (109 rows).

* Rows by family: WRITE 30, READ 15, SETATTR size 6, durability 16, recovery
  28, sessions 10, revocation 4.
* By disposition: applicable 92, inapplicable 7 (W-14, W-22, R-09, R-11,
  SS-05, SS-07, RV-02), client-only 3 (W-09, W-15, G-19). The NFSv4.2
  operations are inapplicable and listed in section 1, not as rows.
* By status: covered 53, gap 31, suspected-bug 3 (W-16 and R-06 for B-3,
  SS-08 for B-1), "see COMMIT pilot" 9, inapplicable 7, client-only 3,
  cross-reference or partial 3 (R-02 and RV-04 point to other lanes, D-05 is
  partial). Gap rows that carry a suspected bug: G-14 (B-2), D-02 and D-07
  (B-4), W-21 (B-5), W-24 (B-6), G-12 (B-9), W-08 and D-06 (B-7), G-07 (B-8).

**Gap rows after the gap tests (2026-12-20):** 28 gap rows resolved: covered 22 (21 by independent tests, G-07 by the B-8 fix), needs-recording 1 (W-02 permission arm; D-08 now covered), accepted 1 (D-06, with W-08 under B-7), skipped by decision 2 (G-14, G-26), not an obligation 1 (G-28). Bugs found: 3 (section 3b).

## Lead decisions (2026-12-20)

- **B-1** (no principal check at EXCHANGE_ID; reclaim record keyed on owner and verifier) belongs to the isolation lane: [verify/isolation-design.md](../isolation-design.md) §3.2 and D1-D2. The reclaim record gains the principal there.
- **B-2** (reclaim eligibility per client, not per state): keep client granularity. RFC 8881 §8.4.2.1 lets a server without per-state records rely on the grace period, and Linux nfsd uses the same granularity. What must hold is that a reclaim never grants state that conflicts with another client's reclaimed state; that is RECLAIM_CONFLICT, tested in the locking lane. Reopen if per-state reclaim records become cheap after the isolation work.
- **B-4** (FILE_SYNC/DATA_SYNC acknowledged without checking that storage is durable): fix. A production export refuses to start on a backing filesystem that cannot persist (tmpfs, ramfs, or a mount whose flush is a no-op), with a typed startup error. Ephemeral storage is fixture-only, behind the same cargo feature as the loopback fixture (isolation D6). No stability level is ever claimed beyond what the store provides.
