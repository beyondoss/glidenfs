# Audit: byte-range locking and tenant isolation

Lane `locking-isolation`, base `773abf7`. Read-only audit: no build, no
recording, `audit.py` not run (rows were derived from the RFC text in
`~/.cache/tmp/gnfs-programs/rfc/rfc8881.txt` and the code).

## 1. Scope

Part A, byte-range locking: RFC 8881 §9.1.1-9.1.2, §9.2-§9.6, §9.8 (CLOSE),
§9.11 (reclaim), §8.2.2-§8.2.4 (stateid structure, specials, validation as
they apply to lock stateids), §15.1.8 (locking errors), §15.1.9.4-5,
§18.2.3-4 CLOSE, §18.10 LOCK, §18.11 LOCKT, §18.12 LOCKU, §18.38 FREE_STATEID,
§18.48 TEST_STATEID (lock part), RELEASE_LOCKOWNER (§15.2 table, XDR
`OP_RELEASE_LOCKOWNER` "Mandatory not-to-implement"), §20.11 CB_NOTIFY_LOCK
and the `OPEN4_RESULT_MAY_NOTIFY_LOCK` flag (§18.16.3). XDR: `locker4`,
`open_to_lock_owner4`, `exist_lock_owner4`, `LOCK4args/denied/res`, `LOCKT4args`,
`LOCKU4args`, `nfs_lock_type4`. No errata or updating RFC (8434, 9754) changes
these operations as far as the text I read shows; I did not re-fetch errata.

Part B, tenant isolation for the multiplexed server: §2.2.1 (RPC security
flavors), §2.4 and §2.4.3 (client owners, principal, CLID_INUSE), §18.35.4
(EXCHANGE_ID cases 1-9, principal rows), §18.36 CREATE_SESSION, §18.50
DESTROY_CLIENTID, §2.6 and §2.6.3 (security negotiation, WRONGSEC), §18.29
SECINFO, §18.45 SECINFO_NO_NAME, §4 and §4.2-4.2.3 (filehandles: BADHANDLE,
STALE, FHEXPIRED), §8.2.4 (stateids qualified by client), §2.10 (session ids),
§2.5 (server owner). Product invariants come from AGENTS.md ("Isolate tenants
by construction"), ARCHITECTURE.md "Who can access a volume?", `verify/identity.md`,
`verify/kerberos.md`, `verify/protection.md`.

Tenancy model found in code: one **tenant = one export = one listener = one
`Export { sessions, volume }`** (`crates/glidenfs/src/server.rs:19-22`, `:150-176`).
Nothing in the protocol layer names a tenant; isolation is by object
ownership (per-export `Sessions` registry, `Volume` handle/open/lock tables,
GSS acceptor and context table). Shared across tenants: the process, the
OS filesystem, `static AVAILABLE` counters in `session/space.rs:9` and
`volume/writeback.rs:11`, the connection `Pool` (`server/admission.rs`),
`getrandom`.

Not covered: delegations, layouts, CB_NOTIFY_LOCK delivery (not implemented),
SP4_MACH_CRED/SSV (see `verify/protection.md`), multi-principal behaviour
beyond the already-recorded `verify/identity.md` rows (cross-referenced, not
re-split), Kerberos context security (see `verify/kerberos.md`), RECLAIM
semantics beyond what a LOCK carries (state/grace lane).

Existing checks cited:

- `P1` = `crates/glidenfs/tests/properties/locks.rs::lock_state_matches_the_per_byte_model` (hegel, one client, three lock-owners, per-byte model, asserts every LOCK/LOCKT/LOCKU verdict, denial contents `check_denial`, stateid `advance` seq+1).
- `P2` = same file `lock_range_arithmetic_follows_the_rfc` (LOCK only).
- `U1` = unit tests in `crates/glidenfs/src/volume/locks.rs` (`retirement_failure_preserves_opens_and_locks`, `close_failure_preserves_opens_and_locks`, `final_client_release_retires_unlinked_handle_even_with_stale_claim`, each marked `Kept:`) and the wire tests that replaced the rest: `crates/glidenfs/src/nfs/tests/volume/lockwire.rs` (`lk_last_change_wins_across_open_owners`, `lk_a_rejected_range_split_preserves_every_range_and_stateid`, `lk_unlocking_a_range_leaves_exactly_the_bytes_outside_it`, `lk_an_out_of_range_locktype_is_an_xdr_error`) and `nfs/tests/volume/locks.rs` (`lk_04_05_06_invalid_ranges_are_inval_for_lock_lockt_locku_and_never_bad_range`).
- `LR` = `crates/verify/src/wire/conformance/lock_retirement.rs` (two clients; GlideNFS and Linux nfsd; documented in `verify/notify.md`).
- `ISO` = `crates/verify/src/wire/isolation.rs` `reject_foreign` (two exports: foreign session id gives BADSESSION 10052, foreign FH gives STALE 70, foreign open stateid gives BAD_STATEID 10025).
- `OPT` = `crates/verify/src/wire/conformance/optional.rs:146-153` (RELEASE_LOCKOWNER gives NOTSUPP).
- `NFS-T` = `crates/glidenfs/src/nfs/tests.rs:815-830` `mandatory_errors_survive_an_uncached_retry`.
- `ADM` = `crates/glidenfs/src/server/admission.rs` unit tests; `SPACE` = `session/space.rs:140` `grants_stop_at_the_partition_and_shutdown_returns_it`.

## 2. Obligation table

Abbreviations: D = disposition (A applicable, C client-only, I inapplicable);
Cmp = needs Linux-nfsd or real-client comparison; Proof = decision a kernel or
Stateright model should own. Status: covered, gap, suspected-bug (SB).
`locks.rs` = `crates/glidenfs/src/volume/locks.rs`; `vol.rs` =
`crates/glidenfs/src/volume.rs`; `state.rs` = `crates/glidenfs/src/volume/state.rs`.

### Part A: byte-range locking

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof candidate | status |
|---|---|---|---|---|---|---|---|---|---|
| LK-01 | §18.10.3 "NFS4ERR_INVAL ... Length is equal to zero" (LOCK) | MUST | server | A | locks.rs:19-31 `Region::parse` | P2 (status INVAL), U1 `finite_ranges...` asserts `parse(0,0)==INVAL` | n | range-arithmetic kernel `(offset,length)->Result<Region>` | covered |
| LK-02 | §18.10.3 "sum of length and offset exceeds NFS4_UINT64_MAX" -> INVAL (LOCK) | MUST | server | A | locks.rs:26-28 | P2 (`edge_u64` hits MAX-k), U1 asserts `parse(MAX-5,6)==INVAL` | n | same kernel | covered |
| LK-03 | §18.10.3 length `NFS4_UINT64_MAX` = to EOF for any offset | MUST | server | A | locks.rs:24-26 | P1 (EOF spans), P2 | n | same kernel | covered |
| LK-04 | §18.11.3 "INVAL and BAD_RANGE ... same circumstances as for LOCK" (LOCKT) | MUST | server | A | locks.rs:249 shared parse | none on the wire (U1 calls `parse` only) | n | same kernel | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_04_05_06_invalid_ranges_are_inval_for_lock_lockt_locku_and_never_bad_range` |
| LK-05 | §18.12.3 same rule for LOCKU | MUST | server | A | locks.rs:225 shared parse | none on the wire | n | same kernel | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_04_05_06_invalid_ranges_are_inval_for_lock_lockt_locku_and_never_bad_range` |
| LK-06 | §18.10.3 "32-bit servers ... MUST return NFS4ERR_BAD_RANGE" | MUST | server | I | server is 64-bit (parse handles full u64) | n/a | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_04_05_06_invalid_ranges_are_inval_for_lock_lockt_locku_and_never_bad_range` (inapplicable on a 64-bit server; the table never yields 10042) |
| LK-07 | §18.10.3 "If the server returns NFS4ERR_DENIED, the owner, offset, and length of a conflicting lock are returned" | MUST | server | A | locks.rs:296-311 | P1 `check_denial` (holder known, bytes held with that kind, overlaps, conflicts); LR step 1 (range, kind) | y (Linux reported EOF length as 2^63, notify.md "Local observations") | denial selection `(held locks, request)->Option<conflict>` | covered |
| LK-08 | §18.10.3 "it MUST set the clientid field of the owner field of the denied field" (actual client of the conflicting lock, same or different) | MUST | server | A | locks.rs:307 `out.quad(other.client.0)` | P1 same client (`got.clientid == self.c.clientid`); LR cross-client (notify.md step 1: "conflicting owner, client ID, type and range") | y | - | covered |
| LK-09 | §18.10.4 "If the server is unable to determine the exact offset and length ... the same offset and length ... should be returned" | SHOULD | server | I | server always knows the exact range | n/a | n | - | covered (inapplicable) |
| LK-10 | §18.10.3 "lock_seqid ... MAY be any value and MUST be ignored" (existing-owner) and `open_seqid`, `lock_seqid` in `open_to_lock_owner4` "MUST be ignored" | MUST | server | A | locks.rs:253-259 reads and discards | none: P1 always sends 0 (properties/locks.rs:150-157) | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_10_29_lock_and_open_seqids_are_ignored` |
| LK-11 | §18.10.3 "clientid field of the lock_owner ... MUST be ignored ... derive the client ID from the session ID" (LOCK) | MUST | server | A | locks.rs:259 `x.quad()?` discarded; client taken from `self.client` | none: P1 and `Rig::lock_owner` send the real clientid (properties/locks.rs:141) | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_11_12_the_clientid_inside_a_lock_owner_is_ignored` |
| LK-12 | §18.11.3 same ignore rule for `LOCKT.owner.clientid` | MUST | server | A | locks.rs:253 discarded | none: P1 sends real clientid | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_11_12_the_clientid_inside_a_lock_owner_is_ignored` |
| LK-13 | §18.10.3 non-ordinary file: NF4DIR gives ISDIR | MUST | server | A | locks.rs:216-221 returns WRONG_TYPE for every non-regular kind; pseudo root returns ROFS (`vol.rs:491` `Status(30)`) | none | y | file-type to errno map shared by LOCK/LOCKT/LOCKU/READ... | fixed (fixed: `volume/locks.rs::lockable`, test `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_15_non_regular_files_get_the_type_error_for_every_lock_operation`)  Reading (wire evidence, verify/evidence/locking.toml): §18.10.3 says of LOCK itself that a directory current filehandle returns ISDIR, with no stateid condition, while §8.2.4 makes a stateid whose table entry does not match the current filehandle BAD_STATEID. A directory cannot be opened, so the competing answer is BAD_STATEID; the type is fixed by PUTFH before the stateid is read, so ISDIR is required. The recording sends a valid open stateid of the client for another file: GlideNFS and Linux both answer ISDIR (no deviation). |
| LK-14 | §18.10.3 symlink gives NFS4ERR_SYMLINK | MUST | server | A | locks.rs:219-220 (WRONG_TYPE) | none | y | same map | fixed (fixed: `volume/locks.rs::lockable`, test `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_15_non_regular_files_get_the_type_error_for_every_lock_operation`) |
| LK-15 | §18.10.3 "In all other cases, NFS4ERR_WRONG_TYPE" (fifo, socket) | MUST | server | A | locks.rs:219-220 | none | y | same map | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_15_non_regular_files_get_the_type_error_for_every_lock_operation` |
| LK-16 | §18.11.3 / §18.12.3 same ISDIR/SYMLINK/WRONG_TYPE rule for LOCKT and LOCKU | MUST | server | A | locks.rs:216-221 shared | none | y | same map | fixed (fixed: `volume/locks.rs::lockable`, test `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_15_non_regular_files_get_the_type_error_for_every_lock_operation`) |
| LK-17 | §18.10.3 "On success, the current filehandle retains its value" (LOCK/LOCKT/LOCKU) | MUST | server | A | locks.rs never touches `self.current`; sets `self.state` only | none: P1 re-sends PUTFH each time | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_17_the_current_filehandle_survives_lock_lockt_and_locku` |
| LK-18 | §9.1.2 / §18.10.4 conflict: lock of another lock-owner overlaps and one side is WRITE -> DENIED; READ/READ compatible | MUST | server | A | locks.rs:286-312 | P1 (`model.conflict`), U1 `last_change_wins...` | n | lock-table kernel `(owners,req)->Grant or Denied` (see 4) | covered |
| LK-19 | §18.11.4 "LOCKT ... SHOULD exclude locks for the current lock-owner" | SHOULD | server | A | locks.rs:289-294 `other.name==name && other.client==self.client` | P1 `test_all` (model excludes the same owner) | n | same kernel | covered |
| LK-20 | §18.11.3 "READ_LT and READW_LT are processed in the same way ... WRITE_LT and WRITEW_LT" (LOCKT) | MUST | server | A | locks.rs:34 `kind & 1 == 0` | none: P1 LOCKT sends non-blocking types only (`wire_kind(kind,false)`, properties/locks.rs:205) | n | - | covered: `crates/glidenfs/tests/properties/locks.rs::lock_state_matches_the_per_byte_model` |
| LK-21 | §9.6 blocking types READW_LT/WRITEW_LT: server "should maintain an ordered list" / "is not required" | MAY | server | I | no queue: blocking types behave as non-blocking, DENIED (`locks.rs:34`) | P1 (`blocking` flag drawn, treated like non-blocking) | n | - | covered (inapplicable: no fairness queue) |
| LK-22 | §9.3 / §15.1.8.2 NFS4ERR_DEADLOCK "has been able to determine a ... deadlock" | MAY | server | I | never blocks, so never detects; `grep 10045` empty | n/a | n | - | covered (inapplicable) |
| LK-23 | §9.3 atomic upgrade READ->WRITE succeeds when no conflict, else DENIED; downgrade succeeds | MUST (if supported) | server | A | locks.rs:73-91 `changed_ranges(acquire)` replaces overlapped bytes | P1 (same owner re-locks with other kind; model `set` overwrites) | n | lock-table kernel | covered |
| LK-24 | §9.3 NFS4ERR_LOCK_NOTSUPP when upgrade/downgrade unsupported | MAY | server | I | supported; `grep 10043` empty. `OPEN4_RESULT_LOCKTYPE_POSIX` set (`vol.rs:864` 0x24) | P1 | n | - | covered (inapplicable) |
| LK-25 | §9.2 / §18.10.4 sub-range, overlap or multi-lock relock by same owner: MAY return LOCK_RANGE if no POSIX semantics | MAY | server | A | split/merge at locks.rs:73-91; POSIX flag `vol.rs:864` | P1 (split by LOCKU middle, join adjacent), U1 `lk_unlocking_a_range_leaves_exactly_the_bytes_outside_it` | n | interval-set kernel (split/merge/dedup) | covered |
| LK-26 | §18.12.4 LOCKU of unlocked/sub/overlapping area: MAY return LOCK_RANGE | MAY | server | A | LOCKU always succeeds when stateid valid (locks.rs:222-247) | P1 (`Step::Unlock` over arbitrary spans) | n | - | covered |
| LK-27 | §18.12.3 "server MUST accept any legal value for locktype ... no effect" (LOCKU) | MUST | server | A | locks.rs:225 `Region::parse(x, kind)` rejects kind outside 1..=4 with INVAL; kinds 1-4 all accepted, kind only sets `write`, which `subtract` ignores | P1 uses kind 2 only (`LOCKU, 2`) | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_27_locku_accepts_every_legal_locktype` |
| LK-28 | XDR `nfs_lock_type4` has values 1-4; other value is an XDR error | MUST | server | A | locks.rs:20-22 returns INVAL (22) | none | y | - | fixed (fixed: test `lk_an_out_of_range_locktype_is_an_xdr_error`) |
| LK-29 | §18.12.3 "seqid parameter MAY be any value and the server MUST ignore it" | MUST | server | A | locks.rs:223 `x.word()?` discarded | none (P1 sends 0) | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_10_29_lock_and_open_seqids_are_ignored` |
| LK-30 | §9.4 / §8.2.2 first lock stateid seqid is 1; every LOCK/LOCKU that changes locking status increments it by one, `other` unchanged | MUST | server | A | locks.rs:329-334, 125-126 (`next()`) | P1 `advance` (None needs seq 1, then old.seq+1, same `other`) | n | stateid-seqid kernel (shared with state lane) | covered |
| LK-31 | §9.4 "When there is no such change ... the server MAY increment" | MAY | server | A | always increments (`modify`) | P1 requires +1 always (stricter than MUST) | n | - | covered |
| LK-32 | §8.2.2 seqid wrap: "one (not zero) is the next seqid"; comparisons across wrap use total slot count | MUST | server | A | state.rs:34-39 `next` skips 0; `check` uses a `1<<31` window (state.rs:40-51), not the slot-count rule | `a_seqid_is_current_old_or_bad` (`crates/kernels/tests/stateid_range.rs`) reaches the wrap: `check(u32::MAX, 1)`, `check(1, u32::MAX)`, `next(u32::MAX) == 1` | y | seqid-compare kernel (state lane) | covered: `a_seqid_is_current_old_or_bad` in `crates/kernels/tests/stateid_range.rs` over the Verus `stateid::check` State calls (slot-count window vs 1<<31 window differ only beyond the RFC-defined cases) |
| LK-33 | §9.5 same lock-owner via several open-owners: locking status of each byte "MUST reflect the last LOCK or LOCKU ... independent of the stateid" | MUST | server | A | locks.rs:96-137 sibling transfer (same client, node, name) | U1 `lk_last_change_wins_across_open_owners` (A and B; LOCKU via A removes B's byte 3) | n | lock-table kernel | covered (unit only; no wire or Linux run) |
| LK-34 | §9.5 stateid used for the change gets seqid+1; the other stateid's seqid "MUST NOT be incremented" | MUST | server | A | locks.rs:128-129 only `current.state` advances | U1 (`files.state == left.next()`; `lock_open(right)` accepted at its old seqid) | n | same kernel | covered (unit only) |
| LK-35 | §8.2.4 lock stateid stays valid after LOCKU frees all locks, while the open stays, until FREE_STATEID | MUST | server | A | `Owner` retained, `held` may be empty (locks.rs:196-216) | P1 (re-lock after full unlock reuses the stateid; `advance`) | n | - | covered |
| LK-36 | §8.2.4 lock stateid: wrong `other` gives BAD_STATEID; older seqid gives OLD_STATEID; newer gives BAD_STATEID; seqid 0 means current | MUST | server | A | state.rs:40-51 via locks.rs:239, 226, 276 | stateids.rs `judge` covers OPEN stateids only; P1 never sends a stale lock stateid | n | stateid-check kernel `(sent,current)->Status` | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_36_lock_stateid_validation_for_locku_and_lock` |
| LK-37 | §8.2.4 "client ID in the table entry does not match the client ID of the session -> BAD_STATEID" (lock stateid of another client) | MUST | server | A | locks.rs:224-229 `l.client == self.client` | none: no test sends client A's lock stateid on client B's session | n | same kernel | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_37_48_another_clients_lock_stateid_is_bad_stateid_everywhere` |
| LK-38 | §8.2.4 "table entry does not match the current filehandle -> BAD_STATEID" (lock stateid on another file) | MUST | server | A | locks.rs:226-228 `Arc::ptr_eq(&l.node,&node)` (LOCKU); `open.node` check at :278 (LOCK) | none | n | same kernel | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_38_43_a_stateid_of_another_file_is_bad_stateid` |
| LK-39 | §8.2.4 wrong stateid type: open stateid to LOCKU or to non-new LOCK, lock stateid to CLOSE/OPEN_DOWNGRADE -> BAD_STATEID | MUST | server | A | locks.rs:224-229, 262-268 (lookup only in `locks`); `vol.rs:920` `opens.get` for CLOSE | none | n | same kernel | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_39_a_stateid_of_the_wrong_type_is_bad_stateid` |
| LK-40 | §8.2.3 special stateids (all-zero seq 0, all-ones, {0,UINT32_MAX}) in LOCK/LOCKU -> BAD_STATEID; `{1,0}` current stateid with no current -> BAD_STATEID | MUST | server | A | state.rs:88-100 only `{1,0}` is special; others fall to lookup miss = BAD_STATE | pynfs CSID2/CSID4 registered (`verify/pynfs.tsv:56,58`) but no recorded result in results.md | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_40_special_stateids_are_bad_stateid_for_lock_operations` |
| LK-41 | §8.2.3 current stateid after LOCK is the lock stateid; LOCKU may use `{1,0}` | MUST | server | A | locks.rs:343-345 `self.state=Some(updated)`; state.rs:90-97 | pynfs CSID2, CSID4 (not recorded) | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_41_the_current_stateid_after_open_and_lock_feeds_the_next_lock_operation` |
| LK-42 | §18.10.4 / §9.1.2 LOCK of a type the open's access does not allow: server-defined (OPENMODE) | unkeyed | server | A | locks.rs:278-284 (READ_LT needs access&1, WRITE_LT needs access&2, else 10038) | none | y (Linux returns OPENMODE for the same cases) | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_42_60_lock_and_io_follow_the_access_mode_of_the_open` (needs-recording: Linux nfsd status for a READ_LT on a WRITE-only open (RFC allows OK or OPENMODE; we return OPENMODE)) |
| LK-43 | §18.10.3 new lock-owner: open stateid must belong to this client and this file, else BAD_STATEID; open seq checked | MUST | server | A | locks.rs:262-268 | P1 positive only | n | stateid-check kernel | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_38_43_a_stateid_of_another_file_is_bad_stateid` (and lk_43_new_lock_owner_checks_the_open_stateid_seqid) |
| LK-44 | §18.2.3 CLOSE "server MAY free all outstanding locks ... MUST return failure if any locks would exist after the CLOSE" / §9.8 (LOCKS_HELD) | MUST | server | A | vol.rs:926 `release_locks(&state.other)` frees the open's lock stateids; no LOCKS_HELD path | U1 `last_change_wins...` (after CLOSE of B another client's probe at byte 4 clears, 6 still denied by A's stateid) | y (Linux 4.1 CLOSE with locks) | `close_kernel`: locks freed with the open, no residual conflict | covered (unit only) |
| LK-45 | §18.2.3 CLOSE of an open whose lock-owner holds bytes under a different open (§9.5 transfer): locks that remain must make CLOSE fail or be freed | MUST | server | A | locks.rs:185-188 retains `l.open != id`, so bytes assigned to another open stay | U1 (A's byte 6 survives B's CLOSE) | y | same | covered (unit only) |
| LK-46 | §18.38.3 FREE_STATEID of an open stateid: LOCKS_HELD | MUST | server | A | locks.rs:199-204 open found -> 10037 | pynfs CSID9 registered, no recorded result | y | - | covered: `st_free_stateid_current_stateid_follows_the_rfc` and `st_f16_free_stateid_ok_only_once_no_locks_remain` in `crates/glidenfs/src/nfs/tests/volume/{free,state}.rs` |
| LK-47 | §18.38.3 FREE_STATEID of a lock stateid that still holds locks: LOCKS_HELD; with none: frees it; later use gives BAD_STATEID | MUST | server | A | locks.rs:205-216 | none | y | stateid-lifecycle kernel (state lane) | covered: `st_free_stateid_current_stateid_follows_the_rfc` and `st_f16_free_stateid_ok_only_once_no_locks_remain` in `crates/glidenfs/src/nfs/tests/volume/{free,state}.rs` |
| LK-48 | §18.48 TEST_STATEID on lock stateids: per-id status; other client's id gives BAD_STATEID | MUST | server | A | state.rs:149-172 uses `o.matching(self.client,...)` | none for lock stateids | n | - | covered: `lk_48_test_stateid_reports_each_lock_stateid` and `lk_37_48_another_clients_lock_stateid_is_bad_stateid_everywhere` in `crates/glidenfs/src/nfs/tests/volume/{locks,state}.rs` |
| LK-49 | RELEASE_LOCKOWNER (op 39) in 4.1: "Mandatory not-to-implement", result `NFS4ERR_NOTSUPP` (§15.2 table) | MUST | server | A | nfs.rs:30-31 opcode table (39 -> 10004) incl. the uncached-retry second-op path | NFS-T (39 -> 10004), OPT (Linux and GlideNFS NOTSUPP) | y (done in OPT) | - | covered |
| LK-50 | RELEASE_LOCKOWNER absent => lock-owner state is held until lease/CLOSE/FREE_STATEID (§8.? "lock-owners with no associated locks do not have to be freed") | MAY | server | A | `Owner` entries removed by FREE_STATEID, CLOSE, client expiry only; capped at 4096 (locks.rs:5, 321) | U1 `retirement_failure...` for expiry only | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_50_the_lock_owner_table_is_bounded_visibly_and_recovers_after_free_stateid` |
| LK-51 | §8.3 / §8.4 lease expiry releases the client's locks; conflicting LOCK after expiry succeeds | MUST | server | A | session lease `expire` then `release_clients` (locks.rs:154-181); `expire` called before ops 12, 13, 18 (nfs.rs:178-185) | LR (replacement CREATE_SESSION race, notify.md), U1 `retirement_failure...` | y | lease/retire kernel (session lane) | covered; wire: crates/glidenfs/tests/wirefx/session.rs::lk_51_a_conflicting_lock_is_granted_once_the_holders_lease_has_run_out |
| LK-52 | §8.3 LOCKU after expiry: the stateid is revoked/expired: EXPIRED or BAD_STATEID/BADSESSION | MUST | server | A | LOCKU skips `expire` (nfs.rs:178) but SEQUENCE admission handles it | `crates/glidenfs/src/nfs/tests/courtesy.rs::a_lock_ends_a_lapsed_holder_only_where_it_conflicts`: after a conflict LOCKU meets BADSESSION (§8.4.3), and after a pause with no conflict LOCKU succeeds (`::a_client_paused_past_its_lease_resumes_with_its_opens_and_locks`) | y | `courtesy::step` | fixed: courtesy lane (the server keeps the lock and renews, §8.3 MAY); pynfs COUR1 needs-recording: no pynfs in the E2B image |
| LK-53 | §9.11 / §8.4.2.1 LOCK with reclaim=TRUE outside grace -> NO_GRACE; non-reclaim LOCK during grace -> GRACE | MUST | server | A | locks.rs:233-238 `volume.grant`; grace.rs:294-315 | grace/tests/stateright.rs (admission model) | y | `grace::admit` (exists) | covered (grace lane owns detail) |
| LK-54 | §8.4.2.1 LOCKT during grace: RFC error table lists NFS4ERR_GRACE for LOCKT; a LOCKT answer before reclaims finish can hide unreclaimed locks | unkeyed | server | A | locks.rs:233-247: `grant` only evaluated when `op == 12`; LOCKT never returns GRACE | none | y (Linux nfsd returns GRACE for LOCKT in grace; verify) | `grace::admit` extension | fixed (fixed: LOCKT calls `ordinary_io`, test `lockt_waits_for_the_grace_period_like_lock`) |
| LK-55 | §15.1.9.5 RECLAIM_CONFLICT: a reclaim LOCK that conflicts with another client's reclaimed lock | unkeyed | server | A | locks.rs:296-311 returns DENIED for reclaim too; `grep 10035` empty | none | y | - | fixed (fixed: test `a_lock_reclaim_that_conflicts_with_a_reclaimed_lock_is_reclaim_conflict`) |
| LK-56 | §15.1.9.4 server "is not obliged" to reject a reclaim of a lock that never existed (RECLAIM_BAD) | MAY | server | A | grace.rs:2 "reclaim, not every byte range": any reclaim LOCK during grace is granted if the client has a pending record | none | n | - | covered: `lk_56_a_reclaim_of_a_lock_the_server_never_granted_is_accepted (pins the documented MAY; TI-26 tracks the security angle)` in `crates/glidenfs/src/volume/tests/recovery.rs` |
| LK-57 | §18.16.3 `OPEN4_RESULT_MAY_NOTIFY_LOCK` "indicates that the server may attempt CB_NOTIFY_LOCK"; §20.11.3 server that supports the callback MUST set it | MUST (if CB sent) | server | A | `vol.rs:864` returns 0x24 = LOCKTYPE_POSIX 0x4 + MAY_NOTIFY_LOCK 0x20; no CB_NOTIFY_LOCK sender exists (callback code has only CB_SEQUENCE/CB_RECALL_SLOT) | verify/notify.md: CALLBACK1 fails waiting for CB_NOTIFY_LOCK | y | - | fixed (fixed by not advertising: rflags 0x04, test `lk_open_does_not_advertise_a_callback_it_never_sends`) |
| LK-58 | §20.11 CB_NOTIFY_LOCK itself | MAY | server | I | not implemented | n/a | n | - | covered (inapplicable if LK-57 flag is cleared) |
| LK-59 | §9.1.2 mandatory vs advisory: READ/WRITE with a conflicting mandatory byte-range lock "rejected with NFS4ERR_LOCKED"; advisory locks "have no effect on READs or WRITEs" | MAY | server | I | advisory: no READ/WRITE path reads `volume.locks` except to resolve a lock stateid to its open (`vol.rs:896-901`); LOCKED (10012) is only used for share denies (`vol.rs:889`) | none asserts advisory behaviour | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_59_advisory_locks_do_not_gate_read_or_write` |
| LK-60 | §9.1.2 READ/WRITE with a lock stateid: access mode is that of the associated open | MUST | server | A | vol.rs:896-912 `lock_open` | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/locks.rs::lk_42_60_lock_and_io_follow_the_access_mode_of_the_open` |
| LK-61 | §9.1.1 lock-owner identity = (client, opaque); lock-owners and open-owners are separate namespaces | MUST | server | A | locks.rs:289, 41-46 owner key is `(client, name)`, open-owners keyed in `Open.owner` | P1 (lock-owner names differ from open-owners), LR (same name, two clients conflict) | n | - | covered |
| LK-62 | §18.10.3 lock stateid `other` unique within the client; never reused for another purpose (§8.2.4) | MUST | server | A | locks.rs:322-327 random `other`, collision against opens and locks returns DELAY | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_62_other_values_are_distinct_and_never_special` (collision branch needs an RNG seam: not testable) |
| LK-63 | §9.11 / §18.10: LOCK on a retired (unlinked, last link gone) file | unkeyed | server | A | locks.rs unit `unlink_racing_last_close...` covers retire; LOCK on STALE handle returns STALE at PUTFH | U1 `final_client_release...` | n | - | covered |
| LK-64 | §18.10 resource exhaustion: no silent partial state | MUST (fail loud) | server | A | `MAX_OWNERS` 4096, `MAX_RANGES_PER_STATE` 4096, `MAX_RANGES` 65,536 return DELAY (LOCK) or LOCK_RANGE (LOCKU) without change (locks.rs:96-134, 321) | U1 `lk_a_rejected_range_split_preserves_every_range_and_stateid` | n | - | covered |
| LK-65 | §18.10.3 EOF-length reporting in DENIED when a merged range ends at 2^64-2 | unkeyed | server | A | locks.rs:303-307: `hi - lo + 1` for hi = MAX-1, lo = 0 equals MAX = EOF sentinel (wrong end byte) | none | y | range kernel | fixed (fixed: `Region::denied`, test `lk_a_finite_lock_ending_below_the_maximum_is_never_reported_as_eof`) |

### Part B: tenant isolation and security (rows by invariant)

"INV" rows are product invariants (AGENTS.md "Isolate tenants by construction"
and ARCHITECTURE.md), not RFC keywords. Severity order: cross-tenant reach first.

| id | rule / quote | kw | party | D | production path | existing check | Cmp | proof candidate | status |
|---|---|---|---|---|---|---|---|---|---|
| TI-01 | INV: a connection reaches only its listener's export; sessions, FHs, stateids, clientids belong to it (ARCHITECTURE "A connection inherits its listener's export") | INV | server | A | `server.rs:150-176` one `Export` per listener; `accept(...export...)`; `rpc.rs:47-59` | ISO two exports: foreign session -> BADSESSION, foreign FH -> STALE, foreign open stateid -> BAD_STATEID, own file still readable | n | - | covered |
| TI-02 | INV: a principal/host with no grant for export B cannot connect to B's port (client-to-export grant) | INV | server | A | `server.rs:53-68` `Peers::contains` accepts the one fixed address; AUTH_SYS cred contents ignored (`rpc.rs:155-165`); every loopback process may connect to every port | none; ARCHITECTURE.md "anyone able to reach both listeners can mount both volumes" | n | listener-grant kernel `(peer, export)->Allow` | covered: crates/kernels/tests/admission.rs::foreign_name_is_denied, default_deny, peer_from_another_path_is_denied + crates/glidenfs/tests/isolation.rs::attested_listener_admits_only_attested_peers; row stays open for the SB-T1 red-to-green recording |
| TI-03 | INV with krb5i: only the one granted principal reaches the export; contexts, windows and grants are per export | INV | server | A | `krb5i.rs:80-110` per-`Acceptor` principal, `contexts` table; `server.rs:162-170` | `verify/kerberos.md` witnesses (not re-read here) | n | - | covered (cited, not re-verified) |
| TI-04 | INV: a GSS context created on export A is unusable on export B (context handle namespaces are per acceptor; random 16 byte handle) | INV | server | A | `krb5i.rs:115-165` | `a_context_handle_minted_on_one_export_is_rejected_on_another` (`crates/glidenfs/tests/krb5_isolation.rs`, real TCP, T1.3) | n | - | covered (isolation-3): B answers an A handle byte-for-byte as an unminted one |
| TI-05 | §4 PUTFH: FH of another export -> STALE (not a data path); wrong-length FH -> BADHANDLE (NFS4ERR_BADHANDLE) | MUST | server | A | `vol.rs:415-423` length check (10001) then `by_id` then `catalog` miss gives STALE (`cache.rs:242`); ids are `blake3_keyed(identity_key, created, native handle)` (`recovery.rs:48-62`), 128-bit, key per export | ISO (STALE) ; `vol.rs` test `putfh_rejects_impossible_handle_lengths` (BADHANDLE) | n | - | covered |
| TI-06 | INV: errors do not reveal object existence in another tenant | INV | server | A | same as TI-05: an unknown 16-byte id gives STALE whether it exists elsewhere or never existed | ISO (STALE only) | n | - | covered |
| TI-07 | §4.2.3 volatile FH: server advertises `fh_expire_type`; definitive removal gives STALE, "In all other cases ... should return NFS4ERR_FHEXPIRED" | SHOULD | server | A | `attrs.rs:261` advertises FH4_VOLATILE_ANY (2) but `grep 10014` is empty: cache eviction (`cache.rs:242`), restart in non-recovery mode (random key, `vol.rs:274-276`), and foreign FH all give STALE | none | y | - | closed (decision): FHEXPIRED is not returned, STALE is kept; `crates/glidenfs/src/nfs/tests/volume/handles.rs::fh_expire_type_describes_the_handles_the_export_really_gives` |
| TI-08 | §18.19 / §2.6.3.1.1 PUTFH, PUTROOTFH, PUTPUBFH: set the FH; WRONGSEC only when the flavor is not in the export's SECINFO set | MUST | server | I | applicable on an RPCSEC_GSS export: a call under a service `--krb5-services` does not accept runs, and WRONGSEC is placed as §2.6.3.1.1 says (`nfs/request.rs` `answers_wrongsec`, `rpc/krb5i.rs` `wrongsec`); a wrong flavor is still refused at RPC | `nfs::tests::volume::rfc_fx::fx_wrongsec_waits_for_a_following_lookup_lookupp_or_open_by_name`, `fx_wrongsec_refuses_an_open_create_before_it_makes_the_file`, `fx_wrongsec_is_not_given_to_a_put_alone_before_savefh_or_before_another_put`, `nfs::tests::remainder::a_refused_service_gets_wrongsec_where_the_rfc_places_it`, `tests/krb5_state_protection.rs::a_service_the_listener_does_not_accept_gets_wrongsec_on_the_filehandle` | y | - | covered (fixed by FZ) |
| TI-09 | §18.29.3 SECINFO consumes the current FH; returns the flavors the export accepts | MUST | server | A | `vol.rs:576-614` returns AUTH_SYS or krb5i(integrity) list, then `self.current=None` | pynfs SEC1/SEC2/SECNN1-4 registered | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_secinfo_lists_flavors_and_consumes_the_current_filehandle` (§18.29.3 consumed filehandle, INVAL for an empty name, NOENT, NOTDIR, pseudo root) Wire: `crates/glidenfs/tests/wirefx/tenants.rs::ti_09_secinfo_and_secinfo_no_name_give_one_ordered_array_and_consume_the_filehandle`. |
| TI-10 | §2.6.3.1.1.3 / §18.29: SECINFO on a name in another tenant's namespace cannot occur (single export per FH) | INV | server | A | `Handle::Pseudo` only knows `v000` (`vol.rs:498-505`) | none | n | - | covered: crates/glidenfs/src/nfs/tests/volume/namespace.rs::ns_the_pseudo_root_is_read_only_and_lists_only_v000 (LOOKUP of any name but v000 on the pseudo-root is NOENT); SECINFO on a pseudo name not covered Wire: `crates/glidenfs/tests/wirefx/tenants.rs::ti_10_secinfo_in_the_pseudo_root_finds_only_this_exports_name`. |
| TI-11 | §2.4.3 / §18.35.4 case 5-9: EXCHANGE_ID with an owner whose confirmed record has a different principal and live state must return CLID_INUSE; update by wrong principal -> PERM | MUST | server | A | `session.rs:192-236` `Registry::exchange` never consults a principal; `grep 10017` empty | verify/identity.md rows EID5e, EID5g, EID6e, EID6g: GlideNFS FAILURE/NOT_SAME vs Linux (recorded, red) | y | principal-binding kernel `(record, request principal)->Decision` | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_1_another_principal_cannot_replace_a_client_with_live_state, crates/glidenfs/src/nfs/tests/principals.rs::t3_2_update_by_another_principal_is_perm_and_a_wrong_verifier_is_not_same, the_owner_is_never_locked_out + crates/kernels/tests/principal.rs::every_scenario_of_the_rfc_table; fixed c4f89e6 |
| TI-12 | §18.36.3-4 / pynfs CSESS9: CREATE_SESSION confirming a client record created by a different principal -> CLID_INUSE | MUST | server | A | `session.rs:451-512` `create` checks serial only | verify/identity.md: CSESS9 FAILURE (first CREATE_SESSION succeeded) | y | same kernel | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_3_another_principal_cannot_confirm_or_create_on_a_client_id (CLID_INUSE on CREATE_SESSION); fixed c4f89e6 |
| TI-13 | §8.2.4 stateids "implicitly qualified by the current client ID"; another client's open or lock stateid -> BAD_STATEID | MUST | server | A | `locks.rs:224`, `vol.rs:920-923` (`open.client != self.client`), `state.rs:149-166` | ISO covers cross-export; same-export cross-client stateid not tested | n | stateid-check kernel | covered: crates/glidenfs/src/nfs/tests/volume/state.rs::lk_37_48_another_clients_lock_stateid_is_bad_stateid_everywhere + crates/glidenfs/src/nfs/tests.rs::a_stateid_belongs_to_the_client_of_the_session_it_arrives_on (a5b141d) |
| TI-14 | INV: ClientId guessing: a client id seen elsewhere (in LOCK4denied) must not let another client create sessions on it | INV | server | A | `session.rs:451-512` CREATE_SESSION trusts `clientid + serial` (client ids are returned in LOCK4denied, `locks.rs:307`, serial starts at 1) | none | y | principal-binding kernel (TI-11) | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_3_another_principal_cannot_confirm_or_create_on_a_client_id |
| TI-15 | §18.50 DESTROY_CLIENTID by another principal or for a client with sessions/state -> CLIENT_BUSY | MUST | server | A | `session.rs:547-563` refuses with state/sessions (10074) but no principal check | LR step 2 (CLIENT_BUSY with state) | y | `principal::destroy_client` (Verus; `mut_principal_ignored` red in Verus and `kernels/tests/principal.rs`) | covered: `crates/glidenfs/src/nfs/tests/principals.rs::ti15_another_principal_cannot_destroy_a_client_id`; another principal gets WRONG_CRED (10082, 15.1.6.4, listed for DESTROY_CLIENTID in 15.2), checked before BUSY; decision TI-15 (12-20) |
| TI-16 | §2.10 session ids from other exports: BADSESSION | MUST | server | A | `session.rs:514-520` `find`, per-export table | ISO | n | - | covered |
| TI-17 | §2.4 / §18.35 clientid from another export: STALE_CLIENTID in CREATE_SESSION, DESTROY_CLIENTID | MUST | server | A | `session.rs:464-470`, `:547` per-export `clients` map | `ti_17_a_client_id_of_another_export_is_stale` | n | - | covered: `crates/glidenfs/tests/wirefx/session.rs::ti_17_a_client_id_of_another_export_is_stale` (§15.1.13.5 "A client ID not recognized by the server"; green on unchanged code: CREATE_SESSION and DESTROY_CLIENTID of A's client id on B give 10022, A's session still works) |
| TI-18 | §2.5 / §18.35.3 distinct server_owner per export so clients never trunk across tenants | MUST | server | A | `server.rs:152-158` `identities` HashSet rejects duplicates (recovery mode); `Sessions::with_space` random owner otherwise (`session.rs:392-398`) | ISO `ensure(a.session != b.session && da != db, "export identities aliased")` | n | - | covered |
| TI-19 | INV: no secret/credential shared between tenants: per-export identity key, root id, pseudo id, write verifier | INV | server | A | `vol.rs:270-310`; `epoch.rs`; `recovery.rs` per-export key file | ISO distinct identities | n | - | covered Wire: `crates/glidenfs/tests/wirefx/tenants.rs::ti_19_two_exports_share_no_filehandle_and_no_write_verifier`. |
| TI-20 | INV: overlapping or aliased export roots rejected at startup | INV | server | A | `server.rs:114-124` canonical-path prefix check, `LockedRoot::open` flock `LOCK_EX with NB` (`vol.rs:244-257`) | `ti_20_overlapping_or_aliased_export_roots_are_refused_at_startup` | n | - | covered: `crates/glidenfs/tests/wirefx/tenants.rs::ti_20_overlapping_or_aliased_export_roots_are_refused_at_startup` (duplicate, nested, containing, symlink alias refused; disjoint starts; mutating `claim_root` to accept nesting turns it red). Platform invariant, no RFC text |
| TI-21 | INV: bind-mount, hard-link, symlink aliases between exports | INV | launcher | A | documented as undetectable (ARCHITECTURE "cannot detect all bind mounts, preexisting hard links") | none | n | - | closed (decision): aliasing between exports (bind mounts, hard links, symlinks) is launcher duty, stated in ARCHITECTURE.md |
| TI-22 | INV: no path escape from the export root: single component names, `RESOLVE_BENEATH, NO_MAGICLINKS, NO_XDEV`, no `..` or `/` or NUL | INV | server | A | `vol.rs:444-457`, `RESOLVE` const `vol.rs:44-46`, `child_descriptor` `:394-402`; `parent` (`vol.rs:508-531`) | `vol.rs:1085` `name_is_one_component`, `:1130` `parent_follows_rename_and_stops_at_export_root` | n | - | covered |
| TI-23 | INV resource: connections. One reserved slot per export, max 256 per export, 512 per process | INV | server | A | `admission.rs:5-60` | ADM `full_pool_preserves_each_exports_first_slot` | n | admission kernel (counts) | covered for the reserve; fairness beyond 1 is first-come (SB-T4) Wire: `crates/glidenfs/tests/isolation.rs::exports_that_fill_the_process_leave_another_export_its_connections` (two exports hold all 512 connections, the third is served). |
| TI-24 | INV resource: replay memory partitioned equally per export (cap 64 MiB, 512 MiB per process) | INV | server | A | `space.rs:11-45` `Partition` | SPACE | n | - | covered |
| TI-25 | INV resource: open descriptors / handle cache and catalog partitioned per export; the plan fits `RLIMIT_NOFILE`; a full open table gets an answer that ends (§15.1.1.6) | INV | server | A | `kernels/src/descriptors.rs` (Verus), `cache.rs` catalog `free`, `open.rs` `open_stateid` | `wirefx/descriptors.rs`, `kernels/tests/descriptors.rs`, `data.rs` and `cache/tests.rs` unit tests | n | - | covered |
| TI-26 | INV resource: writeback witness descriptors: 128 per export, 1024 per process, first-come | INV | server | A | `writeback.rs:9-11, 94-99` `Permit::acquire` | tests in `writeback/tests.rs` (budgets); `a_hammering_export_cannot_starve_another_of_its_floor` | n | `budget` kernel | covered (isolation-3): floor per export, 128 ceiling Wire: `crates/glidenfs/tests/wirefx/tenants.rs::ti_26_eight_exports_hammering_writeback_leave_the_ninth_its_floor`. |
| TI-27 | INV resource: byte-range lock table is bounded per export (65,536 owners and ranges) but not per process | INV | server | A | `locks.rs:5-9`, per-`Volume` `locks` Vec | U1 limit tests (per export) | n | `budget` kernel | covered per export: 65,536 lock stateids and 65,536 ranges in each export's State; no process-wide pool since the state core, so a process holds at most that times its exports until each export is its own process Wire: `crates/glidenfs/tests/properties/tenants.rs::an_export_out_of_lock_owners_leaves_the_other_export_its_locks` (A refused with DELAY, B still locks). |
| TI-28 | INV resource: client records (1024 per export), session objects (<=2048 per export), GSS contexts (64 per export, unauthenticated INIT counts) | INV | server | A | `session.rs:210`, `space.rs:84`, `krb5i.rs:154-166` | `lifecycle.rs:1143-1213` (client/sessions limits); none for GSS INIT flood | n | - | covered: crates/glidenfs/src/rpc/krb5i/tests.rs::negotiation_is_capped_per_source_and_per_export_not_by_established (GSS INIT flood) + crates/state/src/model/mod.rs::every_scenario, a_flood_of_unconfirmed_records_never_blocks_a_new_owner |
| TI-29 | INV resource: threads. One OS thread per admitted connection, read timeout 180 s | INV | server | A | `server.rs:300-318`, `rpc.rs:34` | `an_attested_peer_cannot_take_the_whole_export`, `exports_that_fill_the_process_leave_another_export_its_connections` | n | - | covered (slow-loris across exports and across peers; within one peer's own cap slots stay first-come, SB-T4, accepted) Wire: same test as TI-23 (held authenticated connections cannot shut out another export); one export's own slots under a holding peer stay first-come (SB-T4). |
| TI-30 | INV: a writeback or filesystem failure in one export must not fail another | INV | server | A | `writeback.rs:14, 56-62` `failed` flag per `Writeback` (per volume); `syncfs` on a shared filesystem still stalls neighbours (ARCHITECTURE "can stall unrelated work on the same filesystem") | `writeback/tests/stateright.rs` per export | n | - | covered: crates/glidenfs/src/volume/writeback/tests.rs::one_failed_barrier_fences_only_its_export_and_shutdown_drains_the_rest; shared-filesystem syncfs stall is a launcher duty |
| TI-31 | INV: revoking export A (control channel) leaves B functional | INV | server | A | `server/control.rs`, `revocation.rs`, per-target `Grant` | `verify/kerberos.md` "revocation" witnesses; `revoking_one_export_cuts_off_its_open_connection_and_leaves_the_other` (`krb5_isolation.rs`, real binary and control pipe, T1.4) | n | revocation kernel (exists, `server/revocation.rs`) | covered (isolation-3) |
| TI-32 | §2.2.1 / SP4 state protection: SP4_MACH_CRED and SP4_SSV, server must enforce `spo_must_enforce` ops with the machine credential | MUST (if accepted) | server | I | server rejects (`session.rs:373-384`: INVAL without krb5i, NOTSUPP with krb5i) | verify/protection.md (red against Linux, "open protocol failure") | y | - | covered: SP4_MACH_CRED is implemented and enforced (sessions.md CL10, `tests/krb5_state_protection.rs::a_machine_credential_offer_is_accepted_noted_and_enforced`); SP4_SSV is refused NOTSUPP, a MAY (§18.35.3 SP4_SSV is optional for servers) |
| TI-33 | §2.4.3 / §18.35.4 case 1-4: same owner + same principal: replace state only after CREATE_SESSION confirms; old client record removed | MUST | server | A | `session.rs:192-236`, `create` `:238-336` (`volume.release_clients(old)`) | LR step 3 (replacement), lifecycle.rs `cl_a_replacement_commits_only_on_confirmation` | n | registry kernel | covered |
| TI-34 | INV: clientid / session id / stateid `other` are unguessable (getrandom, 64/128/96 bits) | INV | server | A | `session.rs:24-28`, `:205`, `state.rs:14-22` | none (statistical, not testable) | n | - | covered (by construction; note `session.rs:205` clientid 64 bits) |
| TI-35 | §8.2.3 stateid specials are not tenant-bound ("can be used with all valid client IDs and filehandles") but anonymous access still checks share denies | MUST | server | A | `vol.rs:880-892` | `shares` tests (other lane) | n | share kernel (exists) | covered (other lane) |
| TI-36 | INV: unauthenticated peers (before EXCHANGE_ID) cannot allocate more than bounded state | INV | server | A | EXCHANGE_ID creates an unconfirmed record (cap 1024); `expire` reclaims | `lifecycle.rs` `failed_sequence_and_unconfirmed_clients_do_not_pin_capacity` | n | - | covered |

## Bugs found by gap tests

None. All 29 Part A gap rows were run as independent RFC-derived tests; every one passed on main at deaf39e (LK-52 needs a recording).

## 3. Suspected bugs, ranked

Order: tenant isolation and security first, then data loss, then protocol
violations. Every expected outcome below is derived from the RFC text or the
stated product invariant, not from the code.

### SB-T1 (tenant isolation, high) No client-to-export grant outside krb5i

Evidence: `server.rs:53-68` (`Peers::fixture`/`contains` allow one address,
the same for every export), `server.rs:300-308` (admit if the peer address
matches), `rpc.rs:155-165` (AUTH_SYS credential bytes parsed and dropped).
ARCHITECTURE.md states it: "anyone able to reach both listeners can mount
both volumes ... Production needs a trusted client-to-export grant,
revocation and containment."
Rule: AGENTS.md "Isolate tenants by construction. Scope authority to the tenant. Fail closed."
Test sketch: start two exports A (port pA) and B (port pB) on one process in
AUTH_SYS mode. A process with a workload that was granted only A opens a TCP
connection to pB, runs EXCHANGE_ID, CREATE_SESSION, SEQUENCE, PUTROOTFH,
LOOKUP v000, READDIR. Expected: no RPC reply or `AUTH_ERROR` before any COMPOUND
(the connection is closed by the grant check). Today: succeeds.
Fix direction (recommendation for team-lead): listener grant must be a
verified principal or an authenticated transport; keep AUTH_SYS fixture-only
(TI-02/TI-03).

### SB-T2 (security, intra-export principals, high when multi-principal ships) No principal binding anywhere

Evidence: `session.rs:192-236` (`Registry::exchange` keyed by owner and
verifier only), `:451-512` (`create` keyed by clientid and serial only),
`:547-563` (`destroy_client`), no `10017`/`10027` branches except verifier
mismatch on update. Already recorded red in `verify/identity.md`: CSESS9
(GlideNFS first CREATE_SESSION succeeded), EID5e, EID5g, EID6g.
Extra reach that identity.md does not call out: clientids are disclosed
inside `LOCK4denied` (`locks.rs:307`) and `LOCKT` replies, so any client in
the export learns another client's clientid (RFC requires it, §18.10.3) and,
because `Client.serial` starts at 0 and CREATE_SESSION accepts `serial+1`
(`session.rs:476-486`), can create a session on that client id with no
second credential. That session inherits the victim's opens and locks
(`Files::client`, `vol.rs:334-342`).
Rule: §2.4.3 "If none of the above situations apply, the server MUST return
NFS4ERR_CLID_INUSE"; §18.35.4 case 9 -> PERM; §8.2.4 stateids qualified by client.
Test sketch (needs two principals, krb5i multi-principal or the identity
lane's AUTH_SYS variant): A: EXCHANGE_ID(owner O, v1), CREATE_SESSION, OPEN,
LOCK WRITE_LT [0,10). B (different principal) sends EXCHANGE_ID(O, v2, no
update): expected CLID_INUSE with A's lease live; A's lock still held (LOCKT
from a third client returns DENIED). B sends CREATE_SESSION(A.clientid,
A.serial+1): expected CLID_INUSE / WRONG_CRED; no session created.
Note: in krb5i mode there is one granted principal per export
(`krb5i.rs:80-110`), so cross-tenant exploitation is closed there; the
exposure is AUTH_SYS fixtures and any future multi-principal export.

### SB-T3 (tenant isolation, resource, medium) Process-wide pools are first-come

(a) `writeback.rs:9-11, 94-99`: 128 per export but only 1024 per process;
nine exports at 128 consume all of it and later exports lose the extra
descriptor (each UNSTABLE write degrades to synchronous per the comment at
`writeback.rs:117-119`). Unlike replay space (`space.rs` Partition) this is
not divided by export count.
(b) `locks.rs:5-9`: each export may hold 4096 lock owners (each with a name up
to 1024 bytes) and 65,536 ranges; 256 exports bound nothing process-wide
(~6 MB x 256).
Rule: AGENTS.md invariant "resource limits per tenant"; ARCHITECTURE "reserves
equal export shares" is the stated intent for shared budgets.
Test sketch: launch 12 exports; one client per export performs the first
UNSTABLE WRITE on 128 distinct files. Expected: every export keeps a minimum
(for example 1024/12 witnesses) so export 12 still gets non-synchronous
writes; measure WRITE latency of export 12 before and after exports 1-11 fill
their share. Lock variant: export A creates 4096 lock-owners with
1024-byte names; assert process RSS growth is bounded by a documented
process-wide lock budget, and export B's LOCK still succeeds.

### SB-T4 (tenant isolation, availability, low-medium) Connection pool fairness beyond one slot

Evidence: `admission.rs:5-60`. One slot is guaranteed per export; the rest
(`TOTAL-exports`) are first-come up to 256 per export. With 4 exports, A and
B can pin 255 shared slots each (idle sockets time out only after 180 s,
`rpc.rs:34`) and C and D keep exactly one connection each.
Test sketch: 4 exports. Open 256 idle TCP connections to A and 256 to B, then
a client of C opens its fore connection and a second BIND_CONN_TO_SESSION
back connection. Expected under "no tenant is starved to one connection": the
second connection to C is admitted (needs a documented per-export minimum >1).
Today: closed without a reply.

Status (isolation-2): the per-source part is covered. A Kerberos listener caps
one source address at 32 connections (`admission::may_connect`, Verus, mutant
`mut_connect_unbounded`; real-TCP test `a_kerberos_listener_caps_one_source_address`
in `crates/glidenfs/tests/krb5_sources.rs`, lead decision: 32 keeps nconnect
legal). Superseded (secfix): attested listeners are capped too, a grant
names up to 64 peers.

Status (secfix, security audit of 640d313): five holes closed, each with a
real-TCP or dispatcher attack test written red first and a kernel decision
in `admission.rs` (Verus, liveness partner, red mutant):
(1) pre-auth pool per-source cap 4, taken before the pool of 16
(`may_preauth_from`; `a_silent_source_cannot_fill_the_pre_auth_pool`;
mutant `mut_preauth_source_unbounded`); (2) the 5 s pre-auth deadline covers
writes (`a_peer_that_never_reads_loses_its_pre_auth_slot`); (3) 8 established
contexts per principal, 64 per export (`may_establish`;
`one_principal_cannot_fill_the_export_with_contexts`; mutant
`mut_establish_unbounded`); (4) attested peers capped at 32 connections like
Kerberos sources (`an_attested_peer_cannot_take_the_whole_export`; mutant
`mut_connect_unbounded`); (5) a REPLY record passes the revocation barrier
and closes a revoked connection (`a_revoked_listener_closes_a_connection_that_sends_a_reply`),
and CONTINUE is bound to the source that began the context
(`a_continue_from_another_source_is_an_unknown_handle`).

Status (isolation-3, amended by the state core): (a) and (b) are covered.
Writeback permits (1024 per process, 128 per export) draw on `pool::Pool`, the
one place `budget::acquire` is called, with a floor per export
(`total / exports`, at most the ceiling), so a hammering neighbour cannot take
it. Startup refuses floors that do not fit (`budget::floors_fit`). Tests:
`a_hammering_export_leaves_the_other_its_floor` (`crates/glidenfs/src/pool.rs`),
`a_hammering_export_cannot_starve_another_of_its_floor`
(`volume/writeback/tests.rs`). Lock stateids (65,536) and ranges (65,536) are
bounded per export, in its State; there is no process-wide lock pool
(`crates/glidenfs/tests/properties/tenants.rs::an_export_out_of_lock_owners_leaves_the_other_export_its_locks`).

### SB-A1 (protocol violation, medium) LOCK, LOCKT, LOCKU on non-regular files return the wrong error

Evidence: `locks.rs:216-221` returns `WRONG_TYPE` (10083) for every
non-regular node; for the pseudo root `vol.rs:491` returns `Status(30)`
(NFS4ERR_ROFS) from `node()`.
Rule: RFC 8881 §18.10.3, §18.11.3, §18.12.3: "NF4DIR, NFS4ERR_ISDIR is
returned ... symbolic link, NFS4ERR_SYMLINK ... In all other cases,
NFS4ERR_WRONG_TYPE."
Test sketch: PUTFH(directory) LOCK -> expected ISDIR (21); PUTFH(symlink) LOCK
-> SYMLINK (10029); PUTFH(fifo) LOCK -> WRONG_TYPE (10083); PUTROOTFH LOCK ->
ISDIR; repeat for LOCKT and LOCKU (LOCKU with a made-up stateid still returns
the type error first? the RFC lists the type check without ordering, so only
assert the status for a valid stateid obtained on a regular file and replayed
on the directory FH: expected BAD_STATEID or ISDIR, both acceptable; assert
LOCK and LOCKT strictly).

Resolution: pseudo root is a directory, so ISDIR (not ROFS). A bad locktype is
checked before the file type, since it fails XDR decoding first (SB-A6).

### SB-T7 (protocol, low-medium) FHEXPIRED never returned though FH4_VOLATILE_ANY is advertised

Evidence: `attrs.rs:261` fh_expire_type = 2 (VOLATILE_ANY); `cache.rs:242`
(`entries.get(current).ok_or(STALE)`), `vol.rs:415-423`; `grep 10014 crates`
is empty. Evicted-but-extant objects and every pre-restart handle in
non-recovery mode return STALE.
Rule: §4.2.3: STALE only "if the server can definitively determine that a
volatile filehandle refers to an object that has been removed ... In all
other cases ... NFS4ERR_FHEXPIRED".
Test sketch: LOOKUP a file, force eviction (small `limit`, as in
`cache/tests.rs`), restart in non-recovery mode, PUTFH with the old handle
while the file still exists. Expected FHEXPIRED (10014); today STALE.
Impact: Linux treats STALE as a permanent `ESTALE`; FHEXPIRED makes it re-lookup.
Recommendation: either advertise FH4_PERSISTENT where recovery mode makes it
true, or return FHEXPIRED when the object may still exist.

### SB-A3 (protocol, low-medium) LOCKT ignores the grace period

Evidence: `locks.rs:233-247`: only `op == 12` calls `volume.grant`; LOCKT
reads the lock table during grace when unreclaimed locks are not yet in it.
Rule: §8.4.2.1 grace period; LOCKT's RFC error list includes NFS4ERR_GRACE
(table at the LOCKT row, ~line 19094). Linux nfsd returns GRACE for LOCKT in
grace (confirm in the comparison).
Test sketch: restart server in recovery mode with client A holding a lock;
before A's RECLAIM_COMPLETE, B sends LOCKT over A's range. Expected GRACE (or
DENIED if the server proves the lock); never OK.

### SB-A4 (protocol, low) Reclaim conflict reported as DENIED

Evidence: `locks.rs:296-311` same path for reclaim and ordinary LOCK.
Rule: §15.1.9.5 RECLAIM_CONFLICT is in LOCK's error list (line 19084 area).
Test sketch: after restart, A reclaims WRITE_LT [0,10); B reclaims READ_LT
[5,6) with reclaim=TRUE. Expected RECLAIM_CONFLICT (10035) (confirm Linux).

### SB-A2 (protocol, low) MAY_NOTIFY_LOCK advertised without CB_NOTIFY_LOCK

Evidence: `vol.rs:864` `out.word(0x24)`: 0x20 = OPEN4_RESULT_MAY_NOTIFY_LOCK
(§18.16.3 constant list), 0x4 = LOCKTYPE_POSIX. No sender of CB_NOTIFY_LOCK
exists; verify/notify.md records CALLBACK1 failing while waiting for it.
Rule: §20.11.3 "If the server supports this callback ... it MUST set the flag";
the converse is not stated, and the flag text is "may attempt ... hint only",
so this is spec-permitted but misleading: clients may poll less often.
Test sketch: OPEN, LOCK WRITE_LT by A, READW_LT by B (DENIED), A LOCKU; expect
either rflags without 0x20, or a CB_NOTIFY_LOCK within a bounded time. Cleanest
fix: clear 0x20 until the callback exists.

Resolution: clear the flag rather than build the callback. §18.16.3 calls the
flag "a hint only", and §20.11 makes CB_NOTIFY_LOCK optional; a sender needs a
per-range wait queue, a back-channel send at every LOCKU/CLOSE/expiry, and
retry/expiry handling, all to save clients a poll they must already do (§9.6).
Not setting 0x20 is always correct; add it back with the sender.

### SB-A5 (protocol, low) Merged lock ending at 2^64-2 is reported as EOF

Evidence: `locks.rs:303-307`. A merged range `[0, 2^64-2]` has length
`2^64-1`, the EOF sentinel, so the denied lock appears to include byte 2^64-1.
Test sketch: A LOCK [0,10) then LOCK offset 10 length 2^64-11 (end exclusive
2^64-1, allowed by §18.10.3); B LOCK [2^64-1, 1) must be granted. Then B LOCKT
over [0,1) and read the denied length: expected 2^64-2 (finite), actual 2^64-1.
Also compare Linux EOF reporting (notify.md: Linux reports 2^63).

Resolution: the wire cannot name a finite lock `[0, 2^64-2]` (length 2^64-1 is
EOF). The denial reports the part of it that still conflicts with the request;
§18.11.4 lets the server return another range when it cannot name the exact one.

### SB-A6 (protocol, low) Out-of-range `locktype` returns INVAL instead of BADXDR

Evidence: `locks.rs:20-22`. `nfs_lock_type4` is an XDR enum; an out-of-range
value fails XDR decoding (NFS4ERR_BADXDR, `xdr.rs:6`). Test sketch: LOCK with
locktype 0 and 5, expect 10036.

### Also noted (not bugs, need decisions)

- CLOSE frees locks silently (LK-44): permitted (§18.2.3 MAY). Linux
  comparison would settle whether any client depends on LOCKS_HELD.
- LK-56: server accepts a reclaim of a range it never granted (documented in
  `grace.rs:2`). Under TI-02 this lets a client claim any range during grace.
- LK-32: seqid comparison uses `1<<31`; §8.2.2 specifies a slot-count window.
  `state` lane owns the kernel.

## 4. Proposed batches

Each batch shares one fixture so later lanes record once.

- **B1, one-client wire batch** (extend `properties::locks::Rig`, or a
  conformance case in `crates/verify/src/wire/conformance`): LK-04, 05, 10,
  11, 12, 15, 17, 20, 27, 28, 29, 36, 38, 39, 40, 41, 43, 46, 47, 48, 50, 60,
  and SB-A1, SB-A6. One session, one file, a directory, a symlink, a fifo;
  garbage clientid and seqids; stateid permutations. Pair with Linux.
- **B2, two-client paired batch** (extend `lock_retirement.rs`, runs on Linux
  and GlideNFS): LK-08 (denied clientid), 37, 44, 45 (CLOSE with locks),
  52 (post-expiry LOCKU), 54, 55, 56 (grace LOCKT, reclaim conflict, never-held
  reclaim), 59 (advisory), TI-13, TI-14, TI-15. Needs a restart harness for
  the grace rows (reuse `verify/restart.md` fixture).
- **B3, two-export isolation batch** (extend `isolation.rs`): TI-04 (GSS
  context cross-export, krb5i only), TI-10, TI-17 (foreign clientid in
  CREATE_SESSION and DESTROY_CLIENTID), foreign lock stateid (LOCK, LOCKU,
  TEST_STATEID, FREE_STATEID), wrong-length FH BADHANDLE vs STALE (TI-05),
  TI-20 startup rejection of overlapping roots. Costs one extra stateid and
  clientid pair on top of what `isolate()` already sets up.
- **B4, N-export resource batch** (new load fixture with 4 and 12 exports,
  extends `verify/src/wire/load.rs` / `capacity.rs`): SB-T3a, SB-T3b, SB-T4,
  TI-28 (GSS INIT flood), TI-29 (idle connections), TI-30 (writeback failure
  injected in one export only). Same launcher, different assertions.
- **B5, multi-principal batch** (identity lane's krb5i-with-two-principals
  fixture): SB-T2, TI-11, TI-12, TI-14, LK-37 under distinct principals.
- **B6, restart/eviction batch**: SB-T7 (FHEXPIRED) shares the cache-eviction
  and restart harness with the recovery tests.
- **B7, kernels**: a `range`/`lock-table` kernel (Region parse, split, merge,
  conflict choice, seqid advance) would let Verus own LK-01..03, 18, 19, 23,
  25, 30, 33, 34, 65 and let the hegel model run the same code. Today
  `locks.rs` mixes decisions with mutex handling; extract first, no behaviour change.

## Row evidence status (round 5)

Rows with independent wire evidence are listed in `verify/evidence/locking.toml` (verify/EVIDENCE.md). Of the rows
not in that table, these are not wire evidence by their nature, with the reason:

- No reply differs on a 64-bit server that never blocks, never detects a deadlock and never sends
  CB_NOTIFY_LOCK: LK-06, LK-09, LK-22, LK-24, LK-58. A wait queue is a MAY with no reply of its own: LK-21.
- Only visible after 2^32 operations or in internal bookkeeping or resource budgets with no RFC outcome:
  LK-32, LK-50, LK-64, TI-23 to TI-29, TI-36.
- Decided by the peer address, the launcher, a failing filesystem or the control channel, not a COMPOUND:
  TI-02, TI-20, TI-21, TI-22 (the dot-name replies are namespace NL-05), TI-30, TI-31, TI-34.
- Need a second principal (the decoder cannot read RPCSEC_GSS, AUTH_SYS has one principal): TI-03, TI-04,
  TI-11, TI-12, TI-14, TI-32.
