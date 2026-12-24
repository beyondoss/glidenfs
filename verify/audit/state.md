# Audit: OPEN, CLOSE and state management

Lane `state`. Base `origin/main` 773abf7. Read-only audit: no builds, no
VMs, no recordings. Nothing here was executed. Every "covered" cites a test
that exists in the tree; no row is backed by a recorded build run (the
latest suite fixtures for these tests are the stale `*-milestone.txt`
early-candidate captures). Code lines refer to this commit.

## 1. Scope

RFC 8881 sections read in full and split: §8.2 (stateid definition, types,
structure, special stateids, lifetime and validation, use for I/O and
SETATTR), §8.3 lease renewal, §8.5 revocation, §9.1.1 and §9.5 owners,
§9.7 share reservations, §9.8 OPEN/CLOSE, §9.9 upgrade and downgrade,
§9.10 parallel OPENs, §9.11 reclaim pointer, §16.2.3.1.2 current stateid
(needed by §8.2.3), §18.2 CLOSE, §18.16 OPEN (arguments, results,
description, implementation), §18.18 OPEN_DOWNGRADE, §18.38 FREE_STATEID,
§18.48 TEST_STATEID, §18.51 RECLAIM_COMPLETE, the §15.2 error lists for
these operations, and §8.4.2.1 for the GRACE rules RECLAIM_COMPLETE sets.
XDR: CLOSE4args/res, OPEN4args/res (createhow4, open_claim4,
open_delegation4), OPEN_DOWNGRADE4args/res, FREE_STATEID4args/res,
TEST_STATEID4args/res, RECLAIM_COMPLETE4args/res (RFC 8881 §§18.x, text
copy in `~/.cache/tmp/gnfs-programs/rfc/rfc8881.txt`).
Errata: none verified (EID 7324 and 7386 do not touch these sections);
RFC 5661 reported errata not consulted (network not used).
Updating RFCs: RFC 8178 (minor-version rules) does not change these
operations. RFC 8434 (pNFS layouts) adds layout stateids, inapplicable
(no layouts, `crates/verify/src/wire/conformance/declines.rs` expects none).

Not covered here: exclusive-create details of §18.16.3-4 (EXCLUSIVE4_1
verifier storage, persistence, suppattr_exclcreat) already live in
`verify/protocol.md#exclusive-creation` and are listed as one pointer row
(ST-O40). Byte-range lock stateids (§9.1.2-9.6, LOCK/LOCKU/LOCKT) belong to
the locking lane; rows touch them only where FREE_STATEID, TEST_STATEID or
CLOSE depend on them. Delegations, layouts and CB_* are inapplicable
because no delegation or layout is ever granted. Recovery rows are marked
"recovery lane".

Method. `target/duvet/worklist.md` was not generated (audit.py runs
`cargo install duvet` and curl; skipped). Keyword extraction was
reproduced by grep over the pinned text for the sections above, then every
sentence (keyed and unkeyed) was split by hand. Keyword counts by range
(MUST/SHALL/REQUIRED/MAY/SHOULD/RECOMMENDED): §8.2 16, §8.3 6, §8.5 0,
§9.5 4, §9.7-9.11 6, §18.2 7, §18.16.3-4 48, §18.18 6, §18.38 **0**,
§18.48 **0**, §18.51 6. Existing supplements already cover 9.7, 18.16.3,
18.16.4 and 18.18.3 repeated spans (`verify/duvet/supplements.txt`).

Production surfaces: `crates/glidenfs/src/volume.rs` (open 670, fd 874,
close 915, dispatch 537), `volume/state.rs` (StateId, Grants, OPEN_DOWNGRADE,
TEST_STATEID), `volume/locks.rs:196` (FREE_STATEID, in the lock op arm),
`volume/grace.rs` and `crates/kernels/src/{grace,shares}.rs` (Verus kernels),
`session.rs:699` and `session/lease.rs` (RECLAIM_COMPLETE flag, lease),
`nfs.rs:196,219` (dispatch, RECLAIM_COMPLETE arm).

Negotiated capabilities used by dispositions (all cited from code):
minor version 1 only (`nfs.rs:54`); SP4_NONE only (`nfs.rs:235`);
no delegation or layout ever granted (OPEN returns NONE or NONE_EXT,
`volume.rs:866-871`); rflags always 0x04 = LOCKTYPE_POSIX (MAY_NOTIFY_LOCK is not set: no CB_NOTIFY_LOCK sender)
(`volume.rs:864`); CLAIM_NULL, CLAIM_FH and CLAIM_PREVIOUS only
(`volume.rs:714,728`); lease_time 90 s (`session/lease.rs:5`); each request
acts as the user its credential names (`ARCHITECTURE.md` "Real file owners"); no per-client revoked-state
table: lease expiry discards the whole client and its sessions
(`session/lease.rs:50-95`), SEQUENCE status flags carry only callback
health (`session.rs:746-753`).

## 2. Obligation table

Columns: id; section and short quote; keyword (u = unkeyed); party
(S server, C client); disposition (A applicable, C client-only, N
inapplicable); production path; existing independent check; Linux or real
client comparison needed (y/n); proof candidate; status (covered, gap,
bug = suspected-bug). `P:` names an existing test. "PBT" is
`crates/glidenfs/tests/properties/stateids.rs`
(`stateid_seqids_get_the_rfc_error`, an in-tree property over a wire
client with an independent oracle). "SHARE" is
`crates/verify/src/wire/conformance/shares.rs` with the generated oracle
`verify/fixtures/share-status.in`.

### 2.1 FREE_STATEID (§18.38) and the required-definition test

Keyword extraction produced no rows for §18.38 (0 keywords). The prose
below yields 15 rows by splitting every sentence and adding the rules that
other sections attach to the operation (§8.2.2-8.2.4, §8.5, §15.2,
§16.2.3.1.2). Each is a row; none was visible to Duvet.

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-F01 | §18.38.1 `FREE_STATEID4args { stateid4 fsa_stateid; }` exactly one 16-byte stateid, then end of op; short or long args are NFS4ERR_BADXDR (§15.2 list) | u | S | A | `volume.rs:625` -> `locks.rs:197` decodes one stateid; trailing bytes caught by the compound reader | none | y | - | covered: `st_free_stateid_needs_no_filehandle_and_checks_its_arguments` (`volume/locks.rs`) |
| ST-F02 | §18.38.2 reply is status only, no body on success | u | S | A | `locks.rs:215` returns Ok with nothing written | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::st_f16_free_stateid_ok_only_once_no_locks_remain` |
| ST-F03 | §18.38.3 "free a stateid that no longer has any associated locks (including opens, byte-range locks, delegations, and layouts)" : success frees a lock stateid whose ranges are all released | u | S | A | `locks.rs:205-216` frees only when `owner.held.is_empty()` | none (PBT omits op 45) | y | stateid-life kernel (state, held-set -> LOCKS_HELD or free) | covered: `st_f16_free_stateid_ok_only_once_no_locks_remain` (`nfs/tests/volume/state.rs`) |
| ST-F04 | §18.38.3 "If there are valid locks (of any kind) ... NFS4ERR_LOCKS_HELD ... and the associated stateid will not be freed" : lock stateid with held ranges | u | S | A | `locks.rs:211` | none | y | same kernel; mutant: free when held non-empty | covered: `st_f16_free_stateid_ok_only_once_no_locks_remain` (`nfs/tests/volume/state.rs`) |
| ST-F05 | same, open stateid is a lock of any kind: FREE_STATEID(open stateid) is LOCKS_HELD and the open survives | u | S | A | `locks.rs:198-202`, never removes an open | CSID9 pinned (`verify/pynfs.tsv:63`), early-candidate capture FAILURE (BAD_SEQID, stale fixture), Linux PASS, **no current-build record** | y | same | covered: `st_free_stateid_current_stateid_follows_the_rfc` (`nfs/tests/volume/free.rs`); the pynfs CSID9 current-build record is still absent |
| ST-F06 | same, delegation and layout stateids | u | S | N | no delegation or layout state exists (`volume.rs:866`) | - | n | - | - |
| ST-F07 | same, "will not be freed": after a LOCKS_HELD reply the stateid still validates and the seqid is unchanged | u | S | A | `locks.rs:211` returns before any mutation | none | n | same kernel | covered: `st_free_stateid_current_stateid_follows_the_rfc` (`nfs/tests/volume/free.rs`) |
| ST-F08 | §18.38.3 revoked locks: freeing a revoked stateid acknowledges the loss | u | S | N | no revoked-state table; lease expiry deletes client and stateids (`lease.rs:84-92`), so a revoked stateid reads BAD_STATEID not EXPIRED (see ST-R03) | DELEG8 observes flag clearing on Linux only (`traffic/delegations.rs:285`) | y | - | N |
| ST-F09 | §18.38.3 "once all such revoked state is acknowledged, the server [may] allow that client again to reclaim" | u | S | N | same reason as ST-F08; reclaim is gated by RECLAIM_COMPLETE and the grace book (`grace.rs:294`) | - | n | - | - |
| ST-F10 | §18.38.3 "Once a successful FREE_STATEID is done ..., any subsequent use of that stateid will result in NFS4ERR_BAD_STATEID" (for use in LOCK, LOCKU, READ, WRITE, CLOSE, TEST_STATEID, FREE_STATEID) | u | S | A | `locks.rs:214` `swap_remove`; later lookups miss -> `BAD_STATE` (10025) at `locks.rs:203-206`, `volume.rs:904`, `state.rs:157` | none | y | same kernel (freed -> never valid, "other" never reused) | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (freed lock stateid is BAD_STATEID on all nine operations) |
| ST-F11 | §8.2.4 stateid validation applies: other of a different client or object is BAD_STATEID; seqid above current BAD_STATEID, below OLD_STATEID, zero accepted (§15.2 lists both) | u | S | A | `locks.rs:197-210` (client filter, `id.check`) | none for op 45 (PBT covers CLOSE, OPEN_DOWNGRADE, TEST only) | y | stateid-check kernel (ST-S05) | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-F12 | §8.2.3 special stateids (all-zero, all-ones other) are BAD_STATEID unless the exact special forms; for FREE_STATEID no special form is meaningful | u | S | A | other-zero and other-ones are never allocated (`state.rs:15`) so lookups miss -> BAD_STATEID | none | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (special stateids) |
| ST-F13 | §16.2.3.1.2 "(1,0)" in FREE_STATEID: the operation takes a stateid but returns none, so the current stateid is unchanged; substitution of a current stateid for (1,0) is not stated for this op | u | S | A | `locks.rs:197` calls `stateid(x,false)`, which substitutes the current open or lock stateid with seqid 0 (`state.rs:88-99`); decided 12-21: RFC 8881 §8.2.3 says a stateid (1, 0) "represents the current stateid" for the operation it is passed to and §16.2.3.1.2 says an operation that uses a stateid but returns none "MUST NOT" change it, with no exception for FREE_STATEID, so substitution is required (recorded: GlideNFS frees LOCKU's stateid through (1, 0) and answers LOCKS_HELD for an open's; Linux answers BAD_STATEID for the lock case) | CSID9 sends the current stateid (name only; assertion not read, pynfs checkout absent) | y | - | covered: `st_free_stateid_current_stateid_follows_the_rfc` (`volume/locks.rs`) |
| ST-F14 | §8.2.4 lock stateids "remain valid even if a LOCKU frees all remaining locks ... unless the client frees the stateids via FREE_STATEID" : LOCKU leaves the stateid in place and FREE_STATEID of it succeeds | u | S | A | `locks.rs:236` keeps the Owner after LOCKU; FREE frees it | none | y | same kernel | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::st_f16_free_stateid_ok_only_once_no_locks_remain`, `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-F15 | §18.38 needs no current filehandle; op is allowed without PUTFH and during grace and after storage loss (state release stays available) | u | S | A | `volume.rs:545-549` exempts op 45 from `ordinary_io`/`writeback.ready`; `locks.rs:196` never calls `node()` | none | y | - | covered: `st_free_stateid_needs_no_filehandle_and_checks_its_arguments` (`volume/locks.rs`), `releasing_and_testing_state_stays_available_during_grace` (`volume/state_gaps.rs`) |
| ST-F16 | §15.2 FREE_STATEID error set: BADXDR, BAD_STATEID, DEADSESSION, DELAY, LOCKS_HELD, OLD_STATEID, OP_NOT_IN_SESSION, REP_TOO_BIG..., SERVERFAULT, TOO_MANY_OPS, WRONG_CRED : nothing else (no NOFILEHANDLE, no ROFS) | u | S | A | `locks.rs:196-217`; `budget.check` at `locks.rs:213` | none | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (only OK, BAD_STATEID, OLD_STATEID, LOCKS_HELD occur) |
| ST-F17 | §8.2.4 "other must never be reused for a different purpose within a client ID" : freeing must not make the freed `other` reusable | MUST-ish (lowercase "must") | S | A | `state.rs:14-24` draws 96 random bits and rejects only live collisions (`volume.rs:800-806`, `locks.rs:322-326`); a freed value can recur with probability 2^-96 | none | n | stateid-life kernel with a monotone counter (replace random + live check by a counter-derived other) | covered: B2 (`lk_62_other_values_are_distinct_and_never_special`, `st_f17_a_freed_other_is_never_issued_again_for_another_purpose`) |

Recovery: the method recovers 17 FREE_STATEID rows from unkeyed prose and
cross-references. One (ST-F05) has a pinned upstream test with no current
record. Three (F06, F08, F09) are inapplicable: no delegation, layout or
revoked state exists.

### 2.2 TEST_STATEID (§18.48)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-T01 | §18.48.1 args `stateid4 ts_stateids<>` (count, then 16 bytes each); short array BADXDR | u | S | A | `state.rs:149-153`, `take(count*16)` overflow-checked | none for malformed counts | y | - | covered: `st_test_stateid_with_a_count_the_arguments_cannot_satisfy_is_badxdr` (`volume/locks.rs`) |
| ST-T02 | §18.48.2 reply: NFS4_OK then `tsr_status_codes<>`, one entry per input, same order, count equals input count | u | S | A | `state.rs:154-169` | PBT `Action::Test` (count 1 only, `stateids.rs:243-251`) | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::test_stateid_answers_each_stateid_in_order` (n=0, n=1, n>1) |
| ST-T03 | §18.48.3 "For each stateid, the server returns the status code that would be returned if that stateid were to be used": OK for current, OLD_STATEID below, BAD_STATEID above, BAD_STATEID unknown | u | S | A | `state.rs:156-168`, `StateId::check` `state.rs:40-51` | PBT `judge` oracle, TEST arm | n | stateid-check kernel (ST-S05) | covered |
| ST-T04 | same: "Returning such a status ... is not an error and does not cause COMPOUND processing to terminate" : a non-OK per-stateid code with a top-level OK, following ops still run | u | S | A | `state.rs:166` writes code, returns Ok | PBT TEST arm checks per-id code; no check that a later op runs | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::test_stateid_answers_each_stateid_in_order` (non-OK per-stateid codes under a top-level OK) |
| ST-T05 | "no check for the type of stateid object" : open and lock stateids both testable | u | S | A | `state.rs:158-164` | none for lock stateids | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::test_stateid_answers_each_stateid_in_order`, `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-T06 | "There is no reference to the current filehandle" : works with no PUTFH, or with a mismatching FH | u | S | A | `state.rs:149` takes no `node()` | PBT sends TEST_STATEID with no PUTFH (`stateids.rs:240`) | n | - | covered (no FH only) |
| ST-T07 | "Special stateids are always considered invalid (BAD_STATEID)" including (0,0), (1,0), all-ones | u | S | A | no substitution in `test_stateids`; special others never in tables | none | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::test_stateid_answers_each_stateid_in_order`, `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (Current kind in TEST_STATEID is BAD_STATEID) |
| ST-T08 | "All stateids are interpreted ... with the client for the current session"; another client's stateid is BAD_STATEID | u | S | A | client filter `state.rs:160,163` | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::test_stateid_answers_each_stateid_in_order` (second client) |
| ST-T09 | "Any possible association with a previous instance ... (stale stateids) is not considered" | u | S | A | tables hold only current-instance state | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_stateids_of_a_previous_server_instance_are_bad` |
| ST-T10 | "valid status values ... are OK, BAD_STATEID, OLD_STATEID, EXPIRED, ADMIN_REVOKED, DELEG_REVOKED" : nothing else | u | S | A | `check` returns 10025/10024 only | PBT | n | stateid-check kernel | covered for OK/OLD/BAD |
| ST-T11 | revoked state yields EXPIRED/ADMIN_REVOKED/DELEG_REVOKED | u | S | N | no revoked-state table (see ST-R03) | - | y | - | - |
| ST-T12 | §18.48.3 SEQ4_STATUS_*REVOKED flags drive TEST_STATEID use | u | S | N | SEQUENCE flags carry callback health only (`session.rs:746`) | - | n | - | - |
| ST-T13 | §18.48 allowed during grace and after storage loss | u | S | A | not in `ordinary_io` list (`volume.rs:545`) | none | n | - | covered: `releasing_and_testing_state_stays_available_during_grace` (`volume/state_gaps.rs`) (grace; the storage-loss fence `recovery_ready` is not applied to op 55, `volume.rs` match list, not run) |
| ST-T14 | cost: a count of ~65k stateids scans the lock owner list linearly each (O(n*m)) while holding both global state mutexes (`state.rs:152-153`) | u | S | A | `state.rs:156-165` | none | n | - | perf note, no change now (lead): scan under both state mutexes belongs to the isolation lane budgets (`verify/isolation-design.md` 3.3, D5), see B7 Wire: same test as ST-O38 (the scan is bounded by the per-export cap; B's OPEN is unaffected by A's full table). |

### 2.3 Stateid structure, special stateids, lifetime (§8.2)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-S01 | §8.2 each lock gets a unique stateid; stateid always interpreted against the session's client; same bit pattern for different clients may designate different state | u | S | A | opens and lock owners are keyed by `other` only, global across clients, plus a client check (`volume.rs:904`, `locks.rs:203`); stricter than needed | none | n | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (client column) |
| ST-S02 | §8.2 "Stateids apply to all sessions associated with the given client ID" : a stateid from one session works on another session of the client | u | S | A | state keyed by `ClientId`, not session (`volume.rs:334`) | none | y | - | covered: `crates/glidenfs/src/nfs/tests/independent.rs::ds1_destroying_a_session_leaves_the_clients_open_state` |
| ST-S03 | §8.2 "the current filehandle must be the one associated with that stateid"; §8.2.4 FH mismatch is BAD_STATEID | u | S | A | `Arc::ptr_eq` checks `volume.rs:904,921`, `state.rs:109`; exception: pseudo FH hits `node()` first and returns ROFS(30) in CLOSE and OPEN_DOWNGRADE (bug B5) | none | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (filehandle column), B5 |
| ST-S04 | §8.2.1 open stateids: one per client/open-owner/filehandle triple; changes with upgrade and downgrade | u | S | A | `opens` keyed by `other`, one `Open` per (client, owner, node) via the `same` scan `volume.rs:765-785` | PBT (same other, seqid+1 on re-OPEN, `stateids.rs:128-143`) | n | open-registry kernel | covered |
| ST-S05 | §8.2.2 "When first created the server returns seqid one; increments by one on each change; after NFS4_UINT32_MAX the next value is one, not zero" | MUST | S | A | `StateId::new` seq 1 (`state.rs:19`), `next` wrapping to 1 (`state.rs:34-38`); lock owner starts at 0 then `modify` -> 1 (`locks.rs:329-330`) | `crates/kernels/tests/stateid_range.rs::a_seqid_is_current_old_or_bad` (`state.rs:176`); PBT seq+1 | n | stateid kernel (new, next, check): extract `StateId` arithmetic to `crates/kernels`, Verus no-bound | covered: open `crates/kernels/tests/stateid_range.rs::a_seqid_is_current_old_or_bad`; lock stateids use the same `StateId::next` (`locks.rs:151`), matrix asserts lock seqids 1 then 2 |
| ST-S06 | §8.2.2 client may send seqid 0 meaning "most up-to-date" | u | S | A | `state.rs:43-44` | PBT `Pick::Zero` | n | stateid kernel | covered |
| ST-S07 | §8.2.2 seqid nonzero and lower than current: "required to return NFS4ERR_OLD_STATEID"; greater: BAD_STATEID | MUST | S | A | `state.rs:45-47` | PBT `judge`; unit `state.rs:182-183` | n | stateid kernel | covered |
| ST-S08 | §8.2.2 callback-sent stateids: seqid zero required, BAD_STATEID otherwise | MUST | S | N | no delegations or layouts, so no stateid is sent in a callback | - | n | - | - |
| ST-S09 | §8.2.2 seqid comparison with wraparound: "When one seqid is less than the total slot count for all sessions of the client and another is greater than NFS4_UINT32_MAX minus that count, the former is lower" | u | S | A | `state.rs:45-47` uses a 2^31 half-window instead (`wrapping_sub(n) < 1<<31`); different from the RFC rule for distances between slotcount and 2^31 | wrap case only for MAX->1 (`state.rs:182-184`) | n | stateid kernel; model both rules, prove the RFC rule or record the deviation | decided (lead): keep the 2^31 window; deviation recorded under Lead decisions, B6 |
| ST-S10 | §8.2.2 layout stateids exempt from the client seqid choice | u | S | N | no layouts | - | n | - | - |
| ST-S11 | §8.2.3 reserved others: all-zero and all-ones other "may not be assigned by the server" | u | S | A | `StateId::new` returns DELAY instead of assigning them (`state.rs:16`); lock owner `other` comes from the same generator | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::lk_62_other_values_are_distinct_and_never_special` |
| ST-S12 | §8.2.3 anonymous (0,0): usable in READ, WRITE, SETATTR; "when an existing open denies the form of access requested, access is denied" | u | S | A | `volume.rs:878-897` takes `node.anonymous` read lock and denies by `o.deny & access` (NFS4ERR_LOCKED 10012) | pynfs OPEN31 (stale FAIL capture), CSID tests; SHARE does not cover anonymous I/O | y | share kernel extension (anonymous vs deny) | covered: `anonymous_and_bypass_stateids_honour_an_opens_deny_mode` (`volume/state_gaps.rs`) |
| ST-S13 | §8.2.3 anonymous and bypass "MUST NOT be used on operations to data servers" | MUST | C | N | no data servers | - | n | - | - |
| ST-S14 | §8.2.3 bypass (ones, ones): READ "MAY grant access even if access would normally be denied"; WRITE and SETATTR treat as anonymous | MAY | S | A | `volume.rs:879-884` treats bypass like anonymous for READ too, comment "no bypass" (permitted) | none | y | - | covered: `anonymous_and_bypass_stateids_honour_an_opens_deny_mode` (`volume/state_gaps.rs`) (the MAY is declined; pinned) |
| ST-S15 | §8.2.3 current stateid (seq 1, other 0): replaced by the last stateid returned in the COMPOUND, seqid zero except CLOSE and OPEN_DOWNGRADE which get the exact value; none returned: BAD_STATEID | MUST | S | A | `state.rs:88-99` (`exact` for CLOSE, downgrade); `Files.state` reset by `set` (`volume.rs:495`) | CSID1-10 pinned (`verify/pynfs.tsv`), only early-candidate captures; no current record | y | current-stateid transition in a kernel (op, state) -> state | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_the_current_stateid_follows_16_2_3_1_2`, `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (Current kind); pynfs CSID1-10 current-build record still absent |
| ST-S16 | §8.2.3 "(1,0) when the current stateid is itself special": BAD_STATEID | MUST | S | A | `state` is only ever an open or lock stateid or None; None -> BAD_STATEID (`state.rs:90`) | none (Figure 6 case is CSID? pynfs name unverified) | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (special (1, 0) with no current stateid), `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_the_current_stateid_follows_16_2_3_1_2`. RFC 8881 Figure 5 WRITEs (1, 0) after a PUTFH, which contradicts 8.2.3 and Figure 6; the text (MUST) is followed |
| ST-S17 | §8.2.3 (0, NFS4_UINT32_MAX) "reserved invalid": BAD_STATEID | MUST | S | A | falls to table lookup, miss -> BAD_STATEID | none | n | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-S18 | §8.2.3 other all zero or all ones that matches no defined combination: BAD_STATEID | MUST | S | A | same lookup miss | none | n | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-S19 | §8.2.3 current stateid used with a different current FH than the one it is associated with: BAD_STATEID | u | S | A | `state` cleared by every FH-setting op (`volume.rs:495,607`) so a stale current stateid never reaches another FH; SAVEFH/RESTOREFH pair them (`volume.rs:559,566`) | CSID10 pinned only | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_the_current_stateid_follows_16_2_3_1_2` |
| ST-S20 | §8.2.4 stateid remains valid until client restart, server restart or all locks returned by CLOSE/DELEGRETURN | u | S | A | `volume.rs:925-928`, restart drops `opens` (in memory) | none | n | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (live kinds), `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_stateids_of_a_previous_server_instance_are_bad` |
| ST-S21 | §8.2.4 revoked: stateid stays a valid designation of the revoked state until FREE_STATEID | u | S | N | no revoked-state table; expiry and admin revoke delete state (`lease.rs:84-92`) so such a stateid reads BAD_STATEID | none | y | - | N |
| ST-S22 | §8.2.4 lock stateids remain valid after LOCKU frees every lock while the open stays open | u | S | A | `locks.rs:236` | locking lane | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state.rs::st_f16_free_stateid_ok_only_once_no_locks_remain`, `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-S23 | §8.2.4 "An other value must never be reused ... within a client ID" | MUST (lowercase) | S | A | see ST-F17 | none | n | counter-based allocation kernel | covered: B2 |
| ST-S24 | §8.2.4 validation order: wrong client, FH mismatch, revoked state, wrong type, seqid greater, seqid lower, in that order | u | S | A | CLOSE: client+FH `volume.rs:921`, seqid `volume.rs:924`; type: lock stateid -> `opens.get` miss -> BAD_STATEID | PBT covers type-free cases only | y | order encoded in the stateid kernel | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (client, filehandle, state, type, seqid order; the revoked step has no state to test: lease expiry discards the client) |
| ST-S25 | §8.2.4 wrong-type stateid: "MUST return NFS4ERR_BAD_STATEID" (lock stateid to CLOSE, OPEN_DOWNGRADE; open stateid to LOCKU) | MUST | S | A | `volume.rs:920`, `state.rs:109` (`opens.get` only) | none | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (lock stateid to CLOSE, OPEN_DOWNGRADE, LOCK; open stateid to LOCKU) |
| ST-S26 | §8.2.4 after server restart "SEQUENCE will return an error and the operation taking a stateid is never processed" | u | S | A | session registry is empty after restart | restart evidence (recovery lane) | n | - | covered: crates/glidenfs/src/nfs/tests/session_rows.rs::ss_identifiers_of_a_previous_instance_are_stale_and_never_reused + crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_stateids_of_a_previous_server_instance_are_bad |
| ST-S27 | §8.2.5 client SHOULD use delegation, lock, open, special stateid in that order | SHOULD | C | C | - | - | - | - | - |
| ST-S28 | §8.2.5 "The server however should not try to enforce these ordering rules" : any valid stateid accepted for I/O | u | S | A | `volume.rs:898-912` accepts open or lock stateid, resolves lock to its open | locking lane | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (open and lock stateids both accepted for READ, WRITE, SETATTR size) |
| ST-S29 | §8.2.6 SETATTR: server SHOULD validate stateid, MUST accept a valid delegation stateid | SHOULD/MUST | S | N (delegation) / A (validate) | SETATTR path `volume/attrs.rs` (writes lane) | none | n | - | accepted (lead, 12-20): size path covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`). Without a size attribute SETATTR does not validate the stateid, and that is accepted as-is: §8.2.6 makes validation a SHOULD ("server SHOULD validate stateid"), a SETATTR that changes no size has no share-reservation conflict to police, the stateid carries no authority for it, and no delegation is ever granted so the MUST (accept a valid delegation stateid) has nothing to accept |

### 2.4 Leases and revocation (§8.3, §8.5)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-L01 | §8.3 one lease per client ID covering all its stateids and sessions | u | S | A | `Client.last_renewal` shared (`lease.rs:50-60`, `session.rs:269`) | `swap_renewal_for_test` tests `lifecycle.rs:776-830` | n | lease kernel (renew, expire decision) | covered (unit) |
| ST-L02 | §8.3 successful SEQUENCE, or a reply retrieved from the reply cache, on an unexpired lease renews for lease_time | u | S | A | `nfs.rs:115-118` `pin.accept()` after `begin`, replay included; renewal at pin drop `lease.rs:32-36` | `failed_writes_and_cached_replies_renew_through_the_socket_write` (`lifecycle.rs:857`) | n | lease kernel | covered |
| ST-L03 | §8.3 "If the lease has not expired when SEQUENCE arrives the server MUST renew" | MUST | S | A | `lease.rs:101-110` admit renews only through pin; expiry is `last+PERIOD <= now` at admission | `expiry_retires_the_whole_client_only_after_the_last_reply` (`lifecycle.rs:786`) | n | lease kernel with mutant (skip renew) | covered (unit); no wire check |
| ST-L04 | §8.3 expired lease on SEQUENCE: "MAY renew; depends on whether state was revoked" | MAY | S | A | a lapsed client that holds state becomes a courtesy client and any successful SEQUENCE resumes it with that state (`crates/state/src/session/lease.rs::lapse`, `nfs.rs`) | `crates/glidenfs/src/nfs/tests/courtesy.rs::a_client_paused_past_its_lease_resumes_with_its_opens_and_locks` (red on main: BADSESSION) | y | `courtesy::step` (Verus, 4 mutants red) | fixed: courtesy lane; COUR1 needs-recording |
| ST-L05 | §8.3 "MUST NOT allow the lease to expire while the rest of the COMPOUND operations are executing" | MUST | S | A | `Client::pinned` and the `overdue` list defer expiry (`lease.rs:56-72`); non-SEQUENCE ops re-run `expire` for 12, 13, 18 (`nfs.rs:196-200`) | `overdue_pin_sweep_cost` and `failed_larger_replacement_keeps_incumbent_and_expiry_waits_for_drop` (`lifecycle.rs:832,1074`) | n | lease kernel (pinned => not expired) | covered (unit) |
| ST-L06 | §8.3 after the response is sent the lease "MUST" last at least now + lease_time | MUST | S | A | pin held until the RPC layer wrote the reply, renew at drop (`nfs.rs:11-15`, `lease.rs:32`) | `failed_writes_and_cached_replies_renew_through_the_socket_write` | n | lease kernel | covered (unit) |
| ST-L07 | §8.3 lease can expire only if at least lease_time since the last renewing SEQUENCE and no active COMPOUND | u | S | A | `lease.rs:64-71` | same unit tests | n | lease kernel | covered (unit) |
| ST-L08 | §8.3 lease_time attribute advertised equals the enforced period | u | S | A | `attrs.rs:270` and `lease.rs:5` share `LEASE_SECONDS` | EID9 (`pynfs.tsv:118`) pinned, no current record | y | - | covered: `lease_time_attribute_is_the_period_the_server_enforces` (`session/lifecycle.rs`) |
| ST-L09 | §8.3 sr_status_flags (revocation, CB path, restart reclaim needed, lease move) inform the client | u | S | A/N | CB_PATH_DOWN family and RESTART_RECLAIM_NEEDED produced; SOME_STATE_REVOKED set after a courtesy revocation until FREE_STATEID; ALL_STATE_REVOKED, ADMIN, RECALLABLE and LEASE_MOVE never set: N because no admin revocation, delegation or migration | `every_sequence_reports_restart_reclaim_needed_until_the_global_reclaim_complete` (`session/lifecycle.rs`) | y | `grace::reclaim_needed` | covered (same fix as SQ20) |
| ST-L10 | §8.3 client: send SEQUENCE often enough, handle trunking, NO_GRACE after long partition | MUST | C | C | - | - | - | - | - |
| ST-R01 | §8.5 server may revoke at any time; first occasion restart | u | S | A | restart empties state | recovery lane | y | - | covered: crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_stateids_of_a_previous_server_instance_are_bad + crates/glidenfs/src/nfs/tests/session_rows.rs::ss_identifiers_of_a_previous_instance_are_stale_and_never_reused (restart empties state) |
| ST-R02 | §8.5 second occasion lease expiry; "server is responsible for determining the consequences and informing the client of the scope" | u | S | A | state is kept until a conflict, 24 h or pool pressure; the loss is reported as SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED and EXPIRED on each revoked stateid until FREE_STATEID; a conflict takes the open with its locks, so freeing the open (all the Linux client does) clears the bit (`holding/conflict.rs`, model property `freeing its revoked opens clears a client`) | `crates/glidenfs/src/nfs/tests/courtesy.rs::a_lock_conflicting_with_a_paused_client_is_granted_and_the_loss_is_reported`, `::an_open_conflicting_with_a_paused_clients_share_deny_is_granted`, `::courtesy_clients_beyond_the_cap_are_expired_oldest_first`, `::a_courtesy_client_is_expired_after_the_hold_time` | y | `courtesy::step`, `courtesy::oldest` | fixed: courtesy lane; COUR1 needs-recording |
| ST-R03 | §8.5 third occasion admin or recall-timeout revocation: later use of the stateid gets ADMIN_REVOKED or DELEG_REVOKED | u | S | N | no per-stateid revocation exists (`ARCHITECTURE.md` revocation text covers export-level revoke only) | - | y | - | N |
| ST-R04 | §8.5 client verifies state with TEST_STATEID then FREE_STATEID | u | C | C | - | - | - | - | - |

### 2.5 Share reservations, upgrade, downgrade, owners (§9)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-H01 | §9.7 access 0 is NFS4ERR_INVAL | MUST (supplement) | S | A | `shares.rs:52-54`, `volume.rs:686` | SHARE `//= type=test` at `shares.rs:178-181`; Verus `Scan::new` ensures | y (Linux differs: 10036 BADXDR) | `glidenfs_kernels::shares` (exists) | covered |
| ST-H02 | §9.7 "(request.access & file_state.deny) \|\| (request.deny & file_state.access)" is SHARE_DENIED | MUST | S | A | `shares.rs:90`, `volume.rs:764-778` | SHARE, 3 requesters x 9 held x 16 requests against oracle | y | shares kernel (exists) | covered |
| ST-H03 | §9.7 "file_state ... includes all current opens, including those of the open-owner making the new OPEN" | MUST | S | A | `same` flag adds to result but is still conflict-checked (`shares.rs:90-97`) | SHARE `SameOwner` rows; documents Linux deviation (`shares.rs:190-201`) | y | shares kernel | covered |
| ST-H04 | §9.7 error value for access above 3 or deny above 3 is INVAL (§18.16.4 "MUST") | MUST | S | A | `shares.rs:54`, `volume.rs:682-686` | SHARE covers access 0 only; no test for access 4+ or deny 4+ | n | shares kernel (`new` ensures) | covered: `share_values_outside_the_defined_set_are_inval` (`volume/state_gaps.rs`) |
| ST-H05 | §9.8 client MUST use OPEN for the initial filehandle; deny NONE for clients without deny modes | MUST | C | C | - | - | - | - | - |
| ST-H06 | §9.8 CLOSE removes all share reservations of the open-owner on that file | u | S | A | `volume.rs:925-930` removes the one open (one per owner/file) | PBT closed open -> BAD | n | open-registry kernel | covered |
| ST-H07 | §9.8 "If byte-range locks are held, the client SHOULD release all locks before CLOSE"; server MAY free them; "MUST return failure, NFS4ERR_LOCKS_HELD, if any locks would exist after the CLOSE" | SHOULD/MAY/MUST | C/S | A | GlideNFS frees locks on CLOSE (`volume.rs:926`, `locks.rs:185-188`): no lock survives, so LOCKS_HELD is never required; allowed by MAY | none | y | open-registry kernel: after CLOSE no lock owner references the open | covered: `close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle` (`volume/state_gaps.rs`) |
| ST-H08 | §9.8 unrelated: LOOKUP gives no lock state; without valid stateid the least access is assumed; bypass READ only when DENY_BOTH | u | S | A | anonymous path `volume.rs:878-897`; deny enforcement for READ with (all-ones) refused | none | y | - | covered: `anonymous_and_bypass_stateids_honour_an_opens_deny_mode` (`volume/state_gaps.rs`) |
| ST-H09 | §9.9 OPEN by an owner that already has the file open ORs access and deny, one open, same other, seqid incremented even if modes do not change; one CLOSE | MUST | S | A | `volume.rs:785-810`, `next()` | PBT re-OPEN (`stateids.rs:128-143`) | n | open-registry kernel | covered |
| ST-H10 | §9.9 client may CLOSE with the OPEN's stateid or seqid-0 stateid | u | S | A | `state.rs:43` | PBT `Pick::Zero`; pynfs OPEN8 (pinned) | n | - | covered |
| ST-H11 | §9.9 different filehandles for one object must not be coalesced | MUST | S | N | one filehandle per object (`volume.rs:178-198` object table keyed by device/inode) | - | n | - | N |
| ST-H12 | §9.9 OPEN_DOWNGRADE "stateid has the same other; seqid MUST be incremented even when modes do not change" | MUST | S | A | `state.rs:143-146` | PBT downgrade branch (`stateids.rs:182-190`) | n | - | covered |
| ST-H13 | §9.9 downgrade recomputes access and deny from remaining opens (client SHOULD) | SHOULD | C | C | - | - | - | - | - |
| ST-H14 | §9.10 parallel OPENs of one owner are allowed, ordered by stateid seqid mod wrap | u | S | A | opens mutex serialises (`volume.rs:749`) | PBT is single-threaded | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_parallel_opens_of_one_owner_get_distinct_ordered_seqids` |
| ST-H15 | §9.10 CLOSE and OPEN_DOWNGRADE "should generally be sent with a non-zero seqid" so a lost upgrade is detected | SHOULD | C | C | server side is `state.rs:44-47` | PBT | n | - | covered |
| ST-H16 | §9.1.1 open-owner and lock-owner namespaces are separate; owner scoped by client | u | S | A | open key `(client, owner bytes)` `volume.rs:771`; lock owners keyed by name and open | `SHARE` Requester vary client, owner | n | - | covered |
| ST-H17 | §9.5 multiple open-owners yield multiple open stateids on one file | u | S | A | `volume.rs:771` | SHARE OtherOwner | n | - | covered |
| ST-H18 | §9.11 reclaim opens use CLAIM_PREVIOUS with the current FH being the file | u | S | A | `volume.rs:708-728` | pynfs REBT (reboot profile) | y | grace kernel | covered: `nfs/tests/volume/reclaim.rs::a_reclaim_open_needs_the_file_as_the_current_filehandle` (NOFILEHANDLE, ISDIR, then success) |

### 2.6 OPEN (§18.16)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-O01 | §18.16.1 OPEN4args: seqid, share_access, share_deny, owner (clientid, opaque<1024>), openhow, claim; wrong length BADXDR | u | S | A | `volume.rs:678-693` | `property wire.rs` codec; none for owner > 1024 | y | - | covered: `open_arguments_that_do_not_decode_are_badxdr` (`volume/state_gaps.rs`) |
| ST-O02 | §18.16.3 "OPEN4_CREATE ... claim MUST be CLAIM_NULL, CLAIM_DELEGATE_CUR or CLAIM_DELEGATE_PREV" (name claims) | MUST | S | A | CLAIM_PREVIOUS with create -> INVAL (`volume.rs:696`); CLAIM_FH with create -> INVAL (`volume.rs:712-714`); delegate claims NOTSUPP (`volume.rs:728`) | none | y | - | covered: `open_claim_types_follow_18_16_3` (`volume/state_gaps.rs`) (bug G1: create with CLAIM_FH was NOTSUPP, now INVAL) |
| ST-O03 | §18.16.3 current FH replaced by the opened object on success | u | S | A | `volume.rs:860` | GETFH after OPEN in pilots; `include_following_getfh...` (`nfs/tests.rs:214`) | n | - | covered |
| ST-O04 | §18.16.3 named attribute directory OPEN (EXCLUSIVE on it is INVAL) | u | S | N | OPENATTR is NOTSUPP (`volume.rs:666`); OPEN has no named-attribute directory | `optional.rs` conformance (op 19) | y | - | N |
| ST-O05 | §18.16.3 UNCHECKED4: create if absent; existing file not an error; attrs ignored except size 0 truncates | u | S | A | `creation.rs:124-131` | exclusive/namespace conformance | y | - | covered: crates/glidenfs/src/nfs/tests/volume/open.rs::a_truncating_open_without_write_access_leaves_the_file_alone (UNCHECKED existing file, size 0 truncates with WRITE) + crates/glidenfs/src/nfs/tests/volume/handles.rs::exclusive_retry_after_reopening_volume (UNCHECKED over existing) |
| ST-O06 | §18.16.3 GUARDED4: EXIST if present | u | S | A | `creation.rs:123` | same | y | - | covered: crates/glidenfs/src/nfs/tests/volume/handles.rs::exclusive_retry_after_reopening_volume (GUARDED4 on existing file is EXIST, line 93) |
| ST-O07 | §18.16.3-4 EXCLUSIVE4 and EXCLUSIVE4_1: verifier, persistence, suppattr_exclcreat, persistent-session rules (Table 18) | MUST/SHOULD | S | A | `creation.rs:132-141` | `verify/protocol.md#exclusive-creation` (same-class rows) | y | - | covered: crates/glidenfs/src/nfs/tests/volume/handles.rs::exclusive_retry_after_reopening_volume and exclusive_retry_after_revoking_read_and_reopening_volume (both EXCLUSIVE4 and EXCLUSIVE4_1, verifier match/mismatch), crates/glidenfs/src/volume/creation.rs::exclusive_legacy_and_ambiguous_records* ; PERSIST never granted so Table 18 persistent rules are vacuous |
| ST-O08 | §18.16.3 "The server MUST ignore the clientid in open_owner4 and derive it from the session's SEQUENCE" | MUST | S | A | `volume.rs:687` discards the quad; client from session (`nfs.rs:177`) | none | n | - | covered: `seqid_and_the_owners_clientid_are_ignored` (`volume/state_gaps.rs`) |
| ST-O09 | §18.16.3 "seqid ... MAY be any value and the server MUST ignore it" | MUST | S | A | `volume.rs:679` `x.word()?` discarded | pynfs OPEN2 testServerStateSeqid pinned; none in tree | n | - | covered: `seqid_and_the_owners_clientid_are_ignored` (`volume/state_gaps.rs`) |
| ST-O10 | §18.16.3 claim types: CLAIM_NULL, CLAIM_FH supported; CLAIM_PREVIOUS supported with grace; CLAIM_DELEGATE_CUR, CLAIM_DELEG_CUR_FH not supported (no delegation); CLAIM_DELEGATE_PREV, CLAIM_DELEG_PREV_FH "MAY support" refused | MAY | S | A/N | `volume.rs:714,728`: unsupported claims return NOTSUPP, but only after the GRACE gate: a client that has not sent RECLAIM_COMPLETE gets GRACE for CLAIM_DELEGATE_CUR/CUR_FH (`volume.rs:691`), which the RFC says are valid during grace (bug B4) | `declines.rs` covers wants only | y | claim-admission kernel (claim, reclaim_complete, grace) -> outcome | covered: `open_claim_types_follow_18_16_3` (`volume/state_gaps.rs`) (bug G2: the PREV claims were NOTSUPP; see Lead decisions) |
| ST-O11 | §18.16.3 during grace: non-reclaim OPEN gets NFS4ERR_GRACE; CLAIM_PREVIOUS valid; CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH valid also after grace | u | S | A | `volume.rs:691-694`, `grace.rs:294`, kernel `admit` | pynfs RECC3 (early capture FAIL), `volume/grace.rs` unit tests | y | `glidenfs_kernels::grace::admit` (exists, Verus) | covered: `open_claim_types_follow_18_16_3` (`volume/state_gaps.rs`), kernel `grace::admit`; wire in `nfs/tests.rs` `a_non_reclaim_open_waits_for_the_global_reclaim_complete` |
| ST-O12 | §18.16.3 CLAIM_PREVIOUS after the grace period: NO_GRACE | u | S | A | `grace.rs:296,308` | `grace.rs:382` unit; REBT reboot profile | y | grace kernel | covered (unit); recovery lane |
| ST-O13 | §18.16.3 "reclaim (CLAIM_PREVIOUS) with a delegation type claimed: always granted" | u | S | N | `volume.rs:699` any nonzero delegate_type -> RECLAIM_BAD (10034) | none | y | - | N |
| ST-O14 | §18.16.3 rflags: CONFIRM "MUST NOT be returned" | MUST | S | A | `volume.rs:864` writes 0x24 (bit 0x2 clear) | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_open_result_flags_and_change_info_describe_the_directory` |
| ST-O15 | §18.16.3 LOCKTYPE_POSIX, PRESERVE_UNLINKED, MAY_NOTIFY_LOCK as flags describing the server | u | S | A | `volume.rs:864`: POSIX and MAY_NOTIFY_LOCK set, PRESERVE_UNLINKED not set although unlinked-open files are retained (`volume.rs:404-413` `retire`) | none | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_open_result_flags_and_change_info_describe_the_directory` (PRESERVE_UNLINKED stays clear: the RFC ties it to a promise across a server restart, which an unlinked-open file cannot keep) |
| ST-O16 | §18.16.3 PRESERVE_UNLINKED: if returned, server SHOULD report numlinks 0 after last unlink, promise survives grace | SHOULD | S | N | flag not returned | - | n | - | N |
| ST-O17 | §18.16.3 zero-length component NFS4ERR_INVAL; UTF-8/name checks | u | S | A | `volume.rs:444-455` `component` | utf8 conformance `crates/verify/src/wire/utf8.rs` | n | - | covered (name lane) |
| ST-O18 | §18.16.3 read-only filesystem with WRITE access: NFS4ERR_ROFS | u | S | A | OS error mapping `volume.rs:52-60`; no test of a RO export | none | y | - | covered; wire: `crates/glidenfs/tests/wirefx/readonly.rs::st_o18_open_for_write_or_create_on_a_read_only_filesystem_is_rofs` (E2B only: not `#[ignore]`; mounts a tmpfs with `sudo -n mount` and remounts it read-only, so it runs in the main-check `cargo test -p glidenfs --tests` leg and fails, never skips, when the mount is unavailable; OPEN for READ of an existing file is granted, OPEN for WRITE of it and a create are NFS4ERR_ROFS per §15.1 and the §18.16.5 error list; green on unchanged code). The OS error mapping is also covered by `crates/glidenfs/tests/wirefx/readonly.rs::st_o18_open_for_write_or_create_on_a_read_only_filesystem_is_rofs` |
| ST-O19 | §18.16.3 owner and ACE derivation on create; PERM when attrs name an unauthorized owner | MUST/may | S | A | `creation.rs` ownership rules (`ARCHITECTURE.md` "Whose files are these") | namespace owner tests | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/names.rs::ns_open_create_naming_another_owner_is_perm_and_publishes_nothing` (owner = caller applied, another owner PERM with nothing published). ACEs: no ACL attribute is supported, so no derivation exists to test |
| ST-O20 | §18.16.3 named attributes not removed by truncating OPEN | u | S | N | no named attributes | - | n | - | N |
| ST-O21 | §18.16.3 want flags: exactly one of READ, WRITE, ANY, NO_DELEG, CANCEL in the mask, otherwise client expressed no preference | u | S | A | `want > 0x500` -> INVAL (`volume.rs:682`) | `declines.rs` (wants 0, 0x100..0x500 plus SIGNAL/PUSH) | y | - | covered (matches Linux except ST-O22) |
| ST-O22 | §18.16.3 "If the server supports _WANT_ flags and the client sends them, no delegation MUST be OPEN_DELEGATE_NONE_EXT with ond_why" | MUST | S | A | `volume.rs:867-871`: NO_DELEG -> NOT_WANTED, CANCEL -> CANCELLED, READ/WRITE/ANY -> NOT_SUPP_FTYPE(3) | `declines.rs:42-47`: GlideNFS 3, Linux 2 (RESOURCE) | y | - | covered; difference open (NOT_SUPP_FTYPE says the file type is unsupported, but regular files are the type delegations normally cover) |
| ST-O23 | §18.16.3 no WANT flag and no delegation: OPEN_DELEGATE_NONE or NONE_EXT | MAY | S | A | `volume.rs:867` writes NONE (0) when the want mask is 0 and neither SIGNAL nor PUSH is set; SIGNAL/PUSH alone gives NONE_EXT/3 | `declines.rs:18-27` | y | - | covered |
| ST-O24 | §18.16.3 WND4_CANCELLED / registered "want" cancellation; `server_will_signal_avail` and `will_push_deleg` TRUE requires a later CB_RECALLABLE_OBJ_AVAIL/CB_PUSH_DELEG | MUST | S | N | server never sets a will-signal or will-push boolean (`volume.rs:868-871` writes NOT_WANTED/CANCELLED/NOT_SUPP_FTYPE, none of which carry a boolean) | `declines.rs:49-52` | n | - | N |
| ST-O25 | §18.16.3 NFS4ERR_DELEG_ALREADY_WANTED when a second want is registered | MUST | S | N | no wants are ever registered | - | n | - | N |
| ST-O26 | §18.16.4 "share_access & ~WANT_MASK MUST be READ, WRITE or BOTH, else INVAL"; share_deny likewise | MUST | S | A | `volume.rs:682-686` | SHARE (access 0, deny 0-3, access 1-3); no access 4/5/7 case | n | shares kernel (`new` ensures) | covered: `share_values_outside_the_defined_set_are_inval` (`volume/state_gaps.rs`) |
| ST-O27 | §18.16.4 "If the requester's READ or WRITE operation is not authorized ... MUST return NFS4ERR_ACCESS" | MUST | S | A | decided by the OS using the server's own identity (`volume.rs:458-475`, `reopen_file`); RPC credentials are not mapped (`ARCHITECTURE.md`) | none for ACCESS on OPEN | y | - | covered: real file owners: OPEN asks the kernel as the caller (ARCHITECTURE.md "What is asked when"); `verify/owners/sweep.py` (opens by name and by handle refused with ACCESS) (run as root by `verify/owners/gate.sh`, not by the main check) |
| ST-O28 | §18.16.4 without BIND_PRINC_STATEID the server MUST NOT require the READ/WRITE credentials to match the OPEN's; with it set they MUST match | MUST | S | A | EXCHANGE_ID flags (sessions lane); no principal stored on `Open` (`volume.rs:200-209`) | none | y | - | covered: `nfs/tests.rs::an_open_stateid_works_for_another_principal_of_the_same_session` (READ with another Gss principal on the OPEN's session) |
| ST-O29 | §18.16.4 symlink component: NFS4ERR_SYMLINK; directory: ISDIR; other non-regular: WRONG_TYPE; current FH not a directory: NOTDIR | MUST | S | A | `volume.rs:458-465`, `open_child` | `special` conformance for OPEN on special files? none confirmed | y | - | covered: `open_of_a_non_regular_object_gets_its_specific_type_error` (`volume/state_gaps.rs`) |
| ST-O30 | §18.16.4 conflicting delegations are recalled, DELAY until returned or revoked | MUST | S | N | no delegations | - | n | - | N |
| ST-O31 | §18.16.4 OPEN4_CREATE of an absent name with directory delegations: NOTIFY | u | S | N | no directory delegations | - | n | - | N |
| ST-O32 | §18.16.4.1 client MUST follow every OPEN with GETFH | MUST | C | C | - | - | - | - | - |
| ST-O33 | §2.10.6.4 / §18.16: reply too big handling for OPEN: preflight before changing state | u | S | A | `volume.rs:731` `budget.open` | `include_following_getfh_in_create_and_open_budget` (`nfs/tests.rs:214`) | n | - | covered |
| ST-O34 | §18.16.2 cinfo: before/after change of the directory, atomic flag | u | S | A | `volume.rs:476-480,863`; for CLAIM_FH and CLAIM_PREVIOUS the "directory" is the file itself | none | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_open_result_flags_and_change_info_describe_the_directory` |
| ST-O35 | §18.16.2 attrset: attributes actually set on create | u | S | A | `volume.rs:865`, `attrs::bitmap` | exclusive/namespace conformance | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/names.rs::ns_create_and_open_create_apply_client_set_times` asserts the reply attrset |
| ST-O36 | §18.16.2 OPEN4resok stateid: new on first open by an owner, same other with seqid+1 on upgrade | u | S | A | `volume.rs:785-807` | PBT | n | open-registry kernel | covered |
| ST-O37 | §9.7 (supplement 18.16.4 repeated span) OPEN truncating a file another client holds with DENY_WRITE or with read/write opens | u | S | A | truncation requires a writable descriptor; READ+size 0 returns INVAL from `ftruncate` (`volume.rs:820`) after the share scan passed; RFC says truncation is allowed on OPEN with access WRITE only implicitly | none | y | share kernel extension | decided 12-21 (Linux nfsd reference recorded, state-r4-1): Linux answers INVAL, as GlideNFS does, so the pin stays INVAL (the ledger switch to ACCESS applied only if Linux answered ACCESS). Pinned by `a_truncating_open_without_write_access_leaves_the_file_alone` (`volume/state_gaps.rs`) pins INVAL (ftruncate on a read-only descriptor) with the bytes kept; the RFC names no error. The write-access truncating OPEN against another client's DENY_WRITE is SHARE_DENIED on both peers (§9.7). |
| ST-O38 | §18.16.1 state limits (resource): the server refuses OPEN when out of state records; a per-export cap from the descriptor limit (`kernels/src/descriptors.rs`) | u | S | A | `open.rs` `open_stateid` | `wirefx/descriptors.rs` | n | - | covered: A is refused with SERVERFAULT (§15.1.1.6) at the cap, B still opens (`crates/glidenfs/tests/wirefx/descriptors.rs::past_the_open_limit_the_answer_ends_and_a_close_makes_room`). |
| ST-O39 | §2.10.6.1.3 OPEN is replay-safe: a replayed OPEN returns the cached reply without a second open | u | S | A | slot cache | `nfs/tests.rs::a_replayed_open_returns_the_cached_reply_and_does_not_open_again` | y | session-replay kernel (exists) | covered (identical cached reply; a re-execution would be EXIST) |
| ST-O40 | §18.16.3 / §18.16.4 exclusive create pointer | u | S | A | see ST-O07 | exclusive lane | y | - | covered: exclusive-create pointer: see ST-O07 (crates/glidenfs/src/nfs/tests/volume/handles.rs::exclusive_retry_after_reopening_volume, crates/glidenfs/src/volume/creation.rs::exclusive_legacy_and_ambiguous_records*) |

### 2.7 CLOSE (§18.2)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-C01 | §18.2.1 args `seqid4, stateid4` in that order | u | S | A | `volume.rs:916-917` | PBT `ops.words(&[CLOSE,0]).stateid(sent)` | n | - | covered |
| ST-C02 | §18.2.3 releases only the state of the supplied stateid; other OPENs unaffected | u | S | A | `volume.rs:925` removes one `other` | PBT two owners | n | open-registry kernel | covered |
| ST-C03 | §18.2.3 "The argument seqid MAY have any value, and the server MUST ignore seqid" | MUST | S | A | `volume.rs:916` | PBT sends 0 only; none for nonzero | n | - | covered: `seqid_and_the_owners_clientid_are_ignored` (`volume/state_gaps.rs`) |
| ST-C04 | §18.2.3 on success the current filehandle retains its value | u | S | A | `close` never clears `current` | none | n | - | covered: `close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle` (`volume/state_gaps.rs`) |
| ST-C05 | §18.2.3 SHOULD/MAY locks: client SHOULD release; server MAY free; MUST return failure if locks would exist | SHOULD/MAY/MUST | C/S | A | see ST-H07 | none | y | - | covered: `close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle` (`nfs/tests/volume/open.rs`; `st_c05_close_either_frees_the_locks_or_fails`) |
| ST-C06 | §18.2.3 "The server MAY require that principal, flavor and mechanism that sent OPEN also CLOSE; MAY allow machine or SSV credential" | MAY | S | A | not implemented: any credential on the session closes | none | y | - | decided: MAY not implemented (any credential on the session may CLOSE; the session is already bound to the client's principal, 2.10.8.3). A MAY with no behavior has no RFC-derived assertion; revisit only if multi-user exports are offered (see ST-O27) |
| ST-C07 | §18.2.4 CLOSE reply stateid "SHOULD be the invalid special stateid (other zero, seqid NFS4_UINT32_MAX)" | SHOULD | S | A | `volume.rs:931` writes MAX,0,0,0 | none | n | - | covered: `close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle` (`volume/state_gaps.rs`) |
| ST-C08 | §18.2.4 CLOSE "will either release all file-locking state or return an error" | u | S | A | `release_locks` then remove (`volume.rs:925-926`); a later failing `retire` (`volume.rs:930`) returns an error with state already gone | none | n | open-registry kernel (CLOSE atomic: all or nothing) | covered: B3 (`crates/glidenfs/src/nfs/tests/volume/state_rows.rs::st_c05_close_either_frees_the_locks_or_fails`) |
| ST-C09 | §8.2.4 CLOSE of a lock stateid or unknown other: BAD_STATEID; other client's: BAD_STATEID; old seqid OLD_STATEID; FH mismatch BAD_STATEID | MUST | S | A | `volume.rs:919-924` | PBT (open stateids; not lock stateids, not FH mismatch, not other client) | y | stateid kernel | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (CLOSE column: lock stateid, other client, stale seqid, filehandle mismatch, unknown other) |
| ST-C10 | §15.2 CLOSE error set: ADMIN_REVOKED, BADXDR, BAD_STATEID, DEADSESSION, DELAY, EXPIRED, FHEXPIRED, LOCKS_HELD, MOVED, NOFILEHANDLE, OLD_STATEID, ... STALE, WRONG_CRED; ROFS and ISDIR absent | u | S | A | the pseudo-root and a directory handle answer BAD_STATEID for an unknown stateid, not ROFS or ISDIR (recorded on both peers; verify/evidence/state.toml ST-C10 `error_set` judges every CLOSE reply of the case) | none | y | - | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`), B5 |
| ST-C11 | §18.2 CLOSE during grace and with no FH: no FH is NOFILEHANDLE | u | S | A | `volume.rs:918`; state release not blocked by grace (`volume.rs:545`) | none | n | - | covered: `close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle` (`volume/state_gaps.rs`) (NOFILEHANDLE), `releasing_and_testing_state_stays_available_during_grace` (`volume/state_gaps.rs`) |
| ST-C12 | §18.2.4 CLOSE may make delegations grantable | u | S | N | no delegations | - | n | - | N |
| ST-C13 | §18.2 closing the last open of an unlinked file retires the handle | u | S | A | `volume.rs:930`, `retire` | `st_an_unlink_racing_the_last_close_retires_the_handle` (`locks.rs:613`) | n | - | covered |

### 2.8 OPEN_DOWNGRADE (§18.18)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-D01 | §18.18.1 args order: stateid, seqid, share_access, share_deny | u | S | A | `state.rs:108-112` | PBT `ops...stateid(sent).words(&[0, access, 0])` | n | - | covered |
| ST-D02 | §18.18.3 "(share_access & ~WANT_MASK) must be READ, WRITE or BOTH, else MUST reply INVAL"; deny must be 0-3 | MUST | S | A | `state.rs:112-116` masks the want bits and rejects 0, >3 | PBT access 0..3; no case for 4-7 or WANT bits | n | - | covered: `share_values_outside_the_defined_set_are_inval` (`volume/state_gaps.rs`) |
| ST-D03 | §18.18.3 "bits in share_access SHOULD equal the union of share_access bits of some subset of the opens in effect for the open-owner" ; otherwise SHOULD return INVAL | SHOULD | S | A | `Grants::retain`/`downgrade` (`state.rs:57-85`) tracks access and deny masks independently | PBT `downgrade_allowed` (modelled on Linux nfsd, comment `stateids.rs:62-66`); unit `state.rs:187-199` | y | grants kernel | covered (access and deny checked independently; same-subset reading untested) |
| ST-D04 | §18.18.3 the same for share_deny | SHOULD | S | A | same | same | y | grants kernel | covered |
| ST-D05 | §18.18.3 "possible to be denied due to conflicting share reservations: not short of a defect" | u | S | A | no share check on downgrade (`state.rs:117-134`) | none | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/open.rs::st_d05_downgrade_only_to_a_combination_in_effect` (a downgrade removes access, so no share conflict can arise) |
| ST-D06 | §18.18.3 seqid argument ignored | MUST | S | A | `state.rs:111` | PBT sends 0 | n | - | covered: `seqid_and_the_owners_clientid_are_ignored` (`volume/state_gaps.rs`) |
| ST-D07 | §18.18.3 current FH retains its value; reply stateid same other, seqid+1 (§9.9) | MUST | S | A | `state.rs:143-147` | PBT checks seqid | n | - | covered |
| ST-D08 | §8.2.4 BAD_STATEID for a lock stateid; OLD for lower seqid; (1,0) current stateid accepted with exact seqid | MUST | S | A | `state.rs:88-99,118-122` | PBT (open stateids) | y | stateid kernel | covered: `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (OPEN_DOWNGRADE column: lock stateid, stale seqid; current stateid with the exact seqid) |
| ST-D09 | §15.2 OPEN_DOWNGRADE errors: ... INVAL, MOVED, NOFILEHANDLE, ...; ISDIR absent (the RFC's list does include ROFS, so the row's earlier "ROFS absent" was wrong; the row evidence allows it) | u | S | A | the pseudo-root and a directory handle answer BAD_STATEID, not ROFS or ISDIR (recorded on both peers; ST-D09 `error_set` in verify/evidence/state.toml) | none | y | - | covered: B5, `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) |
| ST-D10 | downgrade swaps the backing descriptor safely under the opens lock | u | S | A | `state.rs:123-143` | `downgrade_cannot_split_or_restore_grants` | n | - | covered (unit) |
| ST-D11 | §18.18.4 may make read delegations grantable | u | S | N | no delegations | - | n | - | N |

### 2.9 RECLAIM_COMPLETE (§18.51), state side

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-K01 | §18.51.1 args `bool rca_one_fs`; reply status only | u | S | A | `nfs.rs:219-237` | pynfs RECC1 (pinned) | n | - | covered: `crates/glidenfs/src/nfs/tests/lifecycle_wire.rs::cs_creation_replay_outlives_its_session_and_completion_is_per_client`; pynfs RECC1 current-build record still absent |
| ST-K02 | §18.51.3 rca_one_fs FALSE: global completion; FH not needed | u | S | A | `nfs.rs:229-235`, `session.rs:702-708` | pynfs RECC1 | n | - | covered: `crates/glidenfs/src/nfs/tests/lifecycle_wire.rs::cs_creation_replay_outlives_its_session_and_completion_is_per_client` |
| ST-K03 | rca_one_fs TRUE requires a current FH; filesystem not migrating: NFS4_OK and ignored | u | S | A | `nfs.rs:220-222` NOFILEHANDLE; `session.rs:703` ignores | none | y | - | covered: `reclaim_complete_for_one_fs_needs_a_filehandle_and_completes_nothing` (`nfs/tests.rs`) |
| ST-K04 | "Once a RECLAIM_COMPLETE is done, no further reclaim ... server returns NFS4ERR_NO_GRACE" | u | S | A | `grace.rs:296-308` kernel `admit` | pynfs RECC2 (early capture FAIL); kernel Verus | y | grace kernel | covered: kernel `admit` (Verus `reclaim && complete ==> NoGrace`, `crates/kernels/tests/grace.rs`), `a_reclaim_after_reclaim_complete_is_no_grace` (`nfs/tests.rs`) |
| ST-K05 | "client MUST send RECLAIM_COMPLETE (FALSE) before its first non-reclaim operation that obtains a lock ... an NFS4ERR_GRACE error will be returned" | MUST | C/S | A | `volume.rs:691` (GRACE when `!complete`) and kernel `admit` `Wait`; two sources of truth: the session `AtomicBool` (`session.rs:131,704`) and the grace book `complete` (`grace.rs:251,265`) | pynfs RECC3 (early capture FAIL) | y | grace kernel; merge the two flags (see bug B4) | covered: one flag decided by `glidenfs_kernels::grace::{admit, complete}` (merged, see Lead decisions); `a_non_reclaim_open_waits_for_the_global_reclaim_complete` |
| ST-K06 | §18.51.4 second global RECLAIM_COMPLETE: NFS4ERR_COMPLETE_ALREADY; a retried COMPOUND with it is not an error | u | S | A | `session.rs:704-706`, `grace.rs:251-253` | unit `lifecycle.rs:358-363`; pynfs RECC4 | n | - | covered: kernel `complete` (Verus), `crates/glidenfs/src/nfs/tests/lifecycle_wire.rs::cs_creation_replay_outlives_its_session_and_completion_is_per_client`; retry case in the session replay lane |
| ST-K07 | "Any locks not reclaimed ... become non-reclaimable" | u | S | A | `grace.rs:240-268` | `prior_completion_holds_grace_without_granting_reclaim` (`nfs/tests/volume/reclaim.rs`) | n | grace kernel | covered (unit); recovery lane |
| ST-K08 | §18.51.4 grace may end when all known clients complete | u | S | A | `finish_if_empty` | unit tests `grace.rs` | n | grace kernel | covered: crates/glidenfs/src/nfs/tests/volume/reclaim.rs::read_write_and_size_setattr_wait_for_the_grace_period (ordinary IO resumes once every pending client completed), crates/glidenfs/src/nfs/tests/volume/publication.rs::progress_extends_recovery_but_cannot_hold_it_indefinitely, kernels/tests/grace.rs |
| ST-K09 | §18.51.4 per-fs misuse: SHOULD be ignored where migration unsupported | SHOULD | S | A | `session.rs:702-703` ("No migrating filesystems here") | none | n | - | covered: `reclaim_complete_for_one_fs_needs_a_filehandle_and_completes_nothing` (rca_one_fs TRUE completes nothing) |
| ST-K10 | §8.4.2.1 server "SHOULD NOT terminate the grace period before a time equal to the lease period"; grace at least the previous lease | SHOULD/must | S | A | `grace.rs:117,173-175` | recovery tests | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/reclaim.rs::grace_lasts_at_least_one_lease_period` (deadline at least one `LEASE_SECONDS`, pending client kept until then) |
| ST-K11 | §8.4.2.1 during grace READ, WRITE and non-reclaim locking get GRACE unless safe | must | S | A | `grace.rs:271-279`, `volume.rs:545` | recovery tests | y | - | covered: crates/glidenfs/src/nfs/tests/volume/reclaim.rs::read_write_and_size_setattr_wait_for_the_grace_period (GRACE) + volume/state_gaps.rs::releasing_and_testing_state_stays_available_during_grace |
| ST-K12 | §18.51 RECLAIM_COMPLETE arrives in a session of a confirmed client only | u | S | A | via SEQUENCE admission | - | n | - | covered: `nfs/tests/lifecycle_wire.rs::st_reclaim_complete_needs_a_session_of_a_confirmed_client` (OP_NOT_IN_SESSION outside a session, BADSESSION for a client with none) |

### 2.10 Prohibited and refused (cross-cutting)

| id | RFC | kw | party | disp | production | existing check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-X01 | OPEN_CONFIRM, RENEW, SETCLIENTID(_CONFIRM), RELEASE_LOCKOWNER, OPEN_CONFIRM are MUST NOT in 4.1 (§17); error NFS4ERR_NOTSUPP | MUST NOT | S | A | `nfs.rs:30-33` returns NOTSUPP (10004) for ops 20, 30, 35, 36, 39 | `mandatory_errors_survive_an_uncached_retry` (`nfs/tests.rs:815`) | n | - | covered |
| ST-X02 | §18.17 OPENATTR optional: NOTSUPP | MAY | S | N | `volume.rs:666` | `optional.rs` conformance | y | - | covered |
| ST-X03 | DELEGRETURN, DELEGPURGE, WANT_DELEGATION, GET_DIR_DELEGATION, LAYOUT*: required operations, behavior with no delegation or layout (BAD_STATEID/NOTSUPP) | MUST | S | A | `volume.rs:666` NOTSUPP for the whole group | `declines.rs`, `optional.rs`, `layouts.rs` | y | - | covered in process: `crates/glidenfs/src/nfs/tests/volume/rows.rs::rows_delegation_and_layout_operations_without_state_refuse_with_listed_statuses`; wire recordings in verify/src/wire/conformance remain |

Counts. 171 rows. Disposition: applicable 142 (3 of them mixed
applicable/inapplicable), client-only 7, inapplicable 22. Status: covered 51
(plus 3 partly covered), gap 78, inapplicable or client-only with no status
13, N 14, recovery lane 7, other-lane pointer 5. Eight rows carry a
suspected bug (B1-B8, all also counted as gap). "Covered" means a test in
the tree checks the behavior; none has a current recorded run, so none
closes a Duvet row.

## 3. Suspected bugs, ranked

Severity order: tenant isolation, protocol, data. None found that loses
data. Premise check for the brief: delegations are not granted, so no
delegation rows were required; FREE_STATEID exists as op 45 inside
`locks()` (`volume.rs:625`, `locks.rs:196-217`).

**B1 REFUTED (fix lane): B1 (protocol, high) FREE_STATEID has no direct test and rides a
substitution rule the RFC does not state for it.** `locks.rs:197` calls
`stateid(x, false)`, so `FREE_STATEID((1,0))` frees the *current* open or
lock stateid. RFC 8881 §18.38 never mentions current-stateid use and
§16.2.3.1.2 says only operations "that use a stateid" keep the current
one. If a client sends the literal special value
(1,0) in a compound where the current stateid is a lock stateid with no
ranges, the lock stateid is silently freed. Evidence: `state.rs:88-99`,
`locks.rs:197`. Failing test sketch (derived from §8.2.3 and §18.38.3):
compound `PUTFH f; OPEN(owner A); LOCK(new owner, 0..10); LOCKU(0..10);
FREE_STATEID(seq=1, other=0)`. Expected (strict reading of §8.2.3, "Special
stateids ... are not associated with client IDs"): the special stateid is
not a freeable object, so BAD_STATEID or the current stateid substituted
(allowed). Pin one outcome by comparing Linux nfsd (`n` in rows ST-F13);
until then the choice is undocumented. Severity low unless Linux
disagrees; kept first because FREE_STATEID is the program's required
probe.

**B2 FIXED (fix lane): B2 (protocol, medium) lock-stateid `other` reuse after FREE_STATEID.**
`StateId::new` draws 96 random bits and rejects only live collisions
(`state.rs:14-24`, `volume.rs:800-806`, `locks.rs:321-326`). §8.2.4 requires
that an `other` is "never reused for a different purpose within a client
ID". After FREE_STATEID (or CLOSE) the value is eligible again. Probability
2^-96 per allocation, so not exploitable, but the property cannot be
proved. Test sketch: kernel property "no allocation ever returns an
`other` seen earlier for this client" over a bounded counter model;
production fix is a per-volume counter encoded into `other`.

**B3 FIXED (fix lane): B3 (protocol, medium) CLOSE is not atomic and not idempotent on a
failed final cleanup.** `volume.rs:925-930` releases the lock owners,
removes the open and clears `self.state`, then `retire(&node)?` can return
an error from a poisoned `handles` mutex. The client sees an error but the
open is already gone; a retry returns BAD_STATEID, never OK. §18.2.4 says
CLOSE "will either release all file-locking state or return an error".
Test sketch (dispatcher-level, as in `locks.rs:573`): poison `handles`,
CLOSE a detached file, expect either success with state gone or an error
with the open and its lock owners still present and a second CLOSE
returning the same result. The existing test only covers `release_clients`.

**B4 FIXED (fix lane): B4 (protocol, medium) unsupported delegation claims return GRACE before
RECLAIM_COMPLETE; two flags decide the same thing.** `volume.rs:691`
returns NFS4ERR_GRACE for every non-CLAIM_PREVIOUS claim while
`session.reclaim_complete()` is false, ahead of the claim switch that
refuses CLAIM_DELEGATE_CUR/CUR_FH with NOTSUPP (`volume.rs:728`). §18.16.3
states those two claims "are valid both during and after the grace
period". The gate is also a second copy of the kernel's `Wait` decision
(`grace.rs` `admit`): `session.reclaim` (`session.rs:131,704`) and the book
`complete` (`grace.rs:251,265`) are separate state. Test sketch: new
client, no RECLAIM_COMPLETE, `OPEN(claim=CLAIM_DELEG_CUR_FH, ...)`;
expected from the RFC: not NFS4ERR_GRACE (BAD_STATEID or NOTSUPP).

**B5 FIXED (fix lane): B5 (protocol, low) CLOSE and OPEN_DOWNGRADE on the pseudo-root FH return
NFS4ERR_ROFS.** `volume.rs:489-491` `node()` returns Status(30) for the
pseudo handle and `close` calls it before looking at the stateid
(`volume.rs:918`; same in `state.rs:117`). §8.2.4: "selected table entry
does not match the current filehandle -> NFS4ERR_BAD_STATEID"; §15.2 lists
neither ROFS nor ISDIR for CLOSE or OPEN_DOWNGRADE. The COMMIT pilot
already fixed the same pattern for COMMIT (`verify/results.md` pseudo-root
paragraph, Linux returned ISDIR). Test sketch: `PUTROOTFH; CLOSE(any
stateid)` expect NFS4ERR_BAD_STATEID.

**B6 DECIDED (lead, state-gaps lane): B6 (protocol, low) seqid ordering uses a 2^31 window, not the §8.2.2
rule.** `state.rs:45-47`. The RFC treats a value as wrapped only when one
side is below the client's total slot count and the other above
NFS4_UINT32_MAX minus that count; otherwise the order is numeric. Test
sketch (derive from the RFC): client has 64 slots; current seqid
2^31+10, sent seqid 10. Neither is near the wrap, so sent is lower:
NFS4ERR_OLD_STATEID. The code computes `(2^31+10).wrapping_sub(10)` = 2^31,
which is not < 2^31, and returns BAD_STATEID. Reaching the case needs 2^31
changes of one stateid, so severity is low; the kernel proof (batch 2)
must either adopt the RFC rule or record the deviation.

**B7 ROUTED (lead, state-gaps lane) to the isolation lane budgets, `verify/isolation-design.md` 3.3 D5: B7 (availability, low-medium) state caps are shared and linear scans run
under global mutexes.** One export holds at most `open_limit` = min(65536 /
exports, 1024) opens (`data.rs:7-9`) and 4096 lock owners (`locks.rs:5`)
across every client; one client can take all of them and every other
client gets DELAY (`volume.rs:801`, `locks.rs:321`). TEST_STATEID scans
`locks` linearly per id with both state mutexes held (`state.rs:152-165`);
60,000 ids against 4096 owners is ~2.5e8 iterations. Test sketch: two
clients, client A opens 1024 files (distinct names), client B OPEN of a new
file; expectation to derive from the product requirement (per-client quota)
not the RFC; and TEST_STATEID with 60,000 ids while a second client issues
GETATTR, measure p99. Needs a decision from team-lead (quota vs per-tenant
export).

**B8 ROUTED (fix lane; lead: identity lane, pointer only): B8 (security, needs decision) OPEN access checks use the server's OS
identity, not the caller's. SUPERSEDED by real file owners: every check is now made as the caller (row ST-O27).** §18.16.4 "If the requester's READ or WRITE
operation is not authorized ... MUST return NFS4ERR_ACCESS". `reopen_file`
(`volume.rs:467-475`) opens through `/proc/self/fd` as the server process.
`ARCHITECTURE.md` documents the single-identity model. Inside one export
every client therefore acts as one user; tenant isolation depends on one
export per tenant. Not a code bug under the current model but a protocol
violation against the MUST; routed to the identity lane.

No suspected bug in the share-reservation kernel itself: `shares.rs` is
Verus-proved and SHARE compares 3 x 9 x 16 cases to the RFC oracle; the
only difference found is Linux's (documented at `shares.rs:190-201`).

## 4. Proposed batches

1. **State-op wire matrix (one PUTFH/OPEN fixture, 2 clients, 2 owners).**
   Rows ST-F01..F05, F10..F16, T01..T10, S05..S07, S15..S19, S25, C01..C04,
   C07, C09, C10, D01..D09, B1, B3, B5. Compound shapes: OPEN+FREE_STATEID(
   current), OPEN+LOCK+LOCKU+FREE_STATEID, special stateids to every
   stateid-taking op, wrong-client stateid, pseudo-root FH. One Linux nfsd
   paired recording. Reuse the PBT wire client (`properties/wire.rs`) and
   the verify crate's `Trace` for capture; add FREE_STATEID and lock-stateid
   TEST_STATEID to the property as new actions so no new fixture is needed.
2. **Stateid kernel.** Extract `StateId::{new,next,check}` and the
   current-stateid substitution (`state.rs:88-99`) into `crates/kernels` as
   a pure (state, event) function: seqid rule (ST-S05..S09, B6), `other`
   allocation without reuse (ST-F17, S23, B2), validation order (ST-S24),
   FREE_STATEID outcome (ST-F03..F10). Verus no-bound; Stateright model of
   open/lock/free histories calling it; mutants: free with held ranges,
   reuse `other`, swap OLD/BAD, zero accepted as old.
3. **Claim and grace admission fixture.** B4, ST-O10..O13, ST-K01..K06,
   ST-K09; reuse the existing reboot profile (`pynfs.tsv` REBT, RECC1-4)
   and add a no-grace, no-RECLAIM_COMPLETE CLAIM_DELEG_CUR_FH probe. One
   recording.
4. **OPEN result and refusal fixture.** ST-O14, O15, O21..O23, O26, O29,
   O34, O37, H04, D02: one OPEN on each file type, malformed access and
   deny, rflags check, want flags compared with Linux (the 3-versus-2
   difference in `declines.rs`).
5. **Lease fixture.** ST-L03..L08: COUR profile already records Linux
   differences; add the sub-lease renew and the lease_time equality check
   (EID9) to the same run. Needs a lease kernel for proofs.
6. **Resource and perf fixture.** B7: quota and TEST_STATEID scan on one
   volume, measured n >= 30.

## 5. Fix lane results

Tests are in `crates/glidenfs/src/volume/locks.rs` (dispatcher level through
`Files::operation`/`open`/`close`) and `volume/state.rs`; expected values
come from the RFC text cited in each test. Tests 1-3 were run RED on the
unfixed code, then GREEN.

- **B1 refuted.** RFC 8881 §8.2.3: the stateid (seqid 1, other 0) "is the
  current stateid ... the last stateid returned by an operation within the
  COMPOUND" for any operation that takes a stateid, and §16.2.3.1.2 says an
  operation that "uses a stateid as an argument but does not return a
  stateid" leaves the current stateid unchanged. FREE_STATEID takes a
  stateid, so substituting the current one (seqid 0) is required, and with
  none established BAD_STATEID is required. The code already did exactly
  this. `st_free_stateid_current_stateid_follows_the_rfc` pins it (current open
  -> LOCKS_HELD, current lock stateid with no ranges -> freed, current
  stateid unchanged afterwards, none -> BAD_STATEID).
- **B2 fixed.** `other` is now boot nonce (4 random bytes) plus a per-volume
  64-bit counter (`Volume::fresh_stateid`, `StateId::new`), so a value is
  never reused within a volume instance and the live-collision DELAY checks
  are gone. Test `lk_62_other_values_are_distinct_and_never_special`. No Verus
  proof: uniqueness is by construction (counter), the decision is not a
  state machine; say so if a proof is wanted.
- **B3 fixed.** CLOSE takes the lock-owner and handle-table guards before
  mutating, then removes locks, the open and the detached handle without a
  fallible step (`Files::close`). Test
  `close_failure_preserves_opens_and_locks` (poisoned handle table: error,
  open and lock owners intact, the retry returns the same error).
- **B4 fixed.** CLAIM_DELEGATE_CUR (2) and CLAIM_DELEG_CUR_FH (5) are
  valid during and after grace (§18.16.3), so the RECLAIM_COMPLETE gate no
  longer applies. No delegation is ever granted, so the delegation stateid
  they carry designates nothing: BAD_STATEID. NFS4ERR_NOTSUPP is not in the
  OPEN error list (§15.2), BAD_STATEID is. Test
  `st_delegation_current_claims_are_never_grace` (both claims, with and
  without RECLAIM_COMPLETE).
- **B5 fixed.** CLOSE and OPEN_DOWNGRADE on the pseudo-root return
  BAD_STATEID (`Files::stateid_node`). Test
  `st_close_and_downgrade_on_the_pseudo_root_are_bad_stateid`.
- Rows now independently tested: ST-F01..F05, F07, F10..F16 (not F06, F08,
  F09: N), ST-T01, T02 (n=0 and n>1), T04, T05, T07, T08, S11, S17, S18, S25
  in part: `free_stateid_*` and `test_stateid_*` in `volume/locks.rs`. ST-F17
  and S23 by B2. No recorded run is attached to any of these rows.

### Open design questions

All five were answered by the lead; see Lead decisions below.

### Lead decisions

Recorded by the `state-gaps` lane before implementing.

1. **B6 seqid wrap.** Keep the 2^31 serial-number window (`StateId::check`).
   RFC 8881 8.2.2 contradicts itself: "when one seqid is less than the total
   slot count ... and another is greater than NFS4_UINT32_MAX minus that
   count, the former is lower" calls the numerically smaller value the
   lower one only by wrapping, while the same sentence says the former is
   "treated as lower despite being numerically greater", and 8.2.4 orders
   by plain numeric comparison ("greater ... BAD_STATEID", "less ...
   OLD_STATEID"). The window is the one self-consistent reading; it
   differs from the numeric rule only for stateids 2^31 or more changes
   apart, which needs 2^31 changes of one stateid. Row ST-S09 carries this.
2. **RECLAIM_COMPLETE flags merged.** The session flag and the grace book's
   `complete` are one fact now: `Volume::reclaimed` (clients that sent a
   global RECLAIM_COMPLETE). `glidenfs_kernels::grace::complete` decides
   COMPLETE_ALREADY, `grace::admit` decides GRACE and NO_GRACE for OPEN and
   LOCK with and without a grace book; production calls both. Verus:
   `complete(already)` returns Already iff `already`; `admit` ensures
   `reclaim && complete ==> NoGrace`; `completion_ranks` proves each
   completion shrinks the set grace waits for, so grace ends once every
   pending client completes or is withdrawn at the deadline (the named
   fairness axiom: each pending client completes or the deadline passes,
   `Grace::enter`). Mutants `mut_complete_twice` and
   `mut_reclaim_after_complete` are red in Verus and in
   `crates/kernels/tests/grace.rs`. One behavior change: a non-reclaim
   LOCK before the client's RECLAIM_COMPLETE is GRACE without a grace
   book too (18.51.3 "an NFS4ERR_GRACE error will be returned"); it used
   to pass there.
3. **CLAIM_DELEGATE_PREV (3) and CLAIM_DELEG_PREV_FH (6).** 18.16.3 and
   10.2.1: a server MAY support them; if it does not, CREATE_SESSION
   purges the previous incarnation's delegations (18.35.4). 15.2 lists
   neither NOTSUPP for OPEN, but lists NO_GRACE, RECLAIM_BAD, GRACE. They
   are reclaim claims, so the GRACE gate applies first (they are not among
   the 18.16.3 exceptions). Afterwards the choice is between NO_GRACE
   (15.1.9.3: "the client making the request has no current role in
   reclaiming locks") and RECLAIM_BAD (15.1.9.4: a reclaim "that could not
   possibly have existed before the server restart or file system
   migration": the claim here is after a client restart, and the server
   does not hold reliable information that no delegation existed). NO_GRACE
   fits; implemented. Status: **needs-recording** for a Linux nfsd
   comparison (Linux behavior is evidence; the RFC decides).
4. **B7** per-client state quotas: owned by the isolation lane budgets
   (`verify/isolation-design.md` 3.3, D5). TEST_STATEID's scan under global
   mutexes (ST-T14) is performance: no change now.
5. **B8** identity lane, pointer only.

### Bugs found by gap tests

- **G1 OPEN4_CREATE with CLAIM_FH returned NFS4ERR_NOTSUPP.** 18.16.3
  requires the claim of a create to carry a name (CLAIM_NULL or a delegation
  claim); NOTSUPP is not in the OPEN error list (15.2); INVAL is. Red on
  unfixed code in `open_claim_types_follow_18_16_3` ("create FH ... left 10004,
  right 22"). Fixed (`Files::open`).
- **G2 CLAIM_DELEGATE_PREV and CLAIM_DELEG_PREV_FH returned NOTSUPP, and an
  open_claim_type4 above 6 did too.** Now NO_GRACE after the GRACE gate (lead
  decision 3) and BADXDR (an XDR enum that does not decode). Same test.
- **G3 A stale lock stateid on another file returned OLD_STATEID, not
  BAD_STATEID.** 8.2.4 validates the filehandle and client before the seqid.
  `Files::fd` checked a lock stateid's seqid inside the lookup, before the
  filehandle; open stateids already checked it after. Red on unfixed code in
  `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (READ, WRITE,
  SETATTR with `Lock, Stale, same_fh: false`). Fixed: `lock_entry` returns
  the entry and the caller checks the seqid last.

### Gap-lane counts

83 rows changed status (all 78 former `gap` rows and 5 partial ones). 74
covered by an independent dispatcher, wire or kernel test (G1 to G3 found by
them); 2 needs-recording (ST-S29 since accepted as-is, ST-O18 since covered, both 12-20) for a Linux nfsd comparison (ST-S29 without a size
attribute, ST-O37 truncating OPEN without WRITE; ST-O10's PREV claims are
the third observation, in lead decision 3); 3 pointers (ST-O27 and ST-O28
identity and sessions lanes, ST-O38 isolation lane); ST-T14 perf note; ST-S09
decided (B6); ST-O18 was blocked on a read-only filesystem fixture (now the E2B-only wirefx readonly test); ST-C06
disposition only. The matrix runs 9 operations x 43 stateid kinds
(`nfs/tests/volume/matrix.rs`), expected values computed from 8.2.3, 8.2.4,
16.2.3.1.2, 18.38.3 and 18.48.3 only. No row has a current recorded run.
