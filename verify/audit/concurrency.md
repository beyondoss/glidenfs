# Obligation audit: concurrency

Lane `concurrency`. Result: no product bug found (12-21 tightening: the wire tests now fail when a race does not happen). The shared state below was
mapped from the code, and the riskiest interleavings plus a seeded multi-client
stress now run against it. Tests: `crates/glidenfs/tests/concurrency/`
(`races.rs` wire races on real threads, `stress.rs` seeded stress) and
`crates/glidenfs/src/nfs/tests/concurrency.rs` (deterministic seam
interleavings). One test-only seam, `seam::mid_anonymous_io`, was added.

Wire races cannot pass vacuously (`races.rs`): each sweeps the offset
between its two requests (`skew`, `skew_wide`), runs past its minimum rounds
until every branch of the race has been seen at least once (cap 20x), and
fails as "vacuous" if one is still missing. Branches: open/open and
lock/lock, each party wins and the requests overlap; retry/original, one
request DELAY and both replied (identical bytes) and exactly one REMOVE;
DESTROY_SESSION/COMPOUND, "destroy delayed, compound ran" (DESTROY DELAY,
REMOVE OK) and "destroy won" (DESTROY OK, REMOVE BADSESSION, file kept), and
a DESTROY answered BADSESSION or a refused COMPOUND beside a delayed DESTROY
is a failure; close/reopen, close first (OK, seqid 1) and reopen first
(OLD_STATEID, seqid 2). `lock_racing_close_and_free_stateid_has_only_the_rfc_outcomes`
allows two outcomes per race (RFC 8881 §18.2.3, §18.38.3, §15.2, quoted in its
doc comment): LOCK first then CLOSE OK / FREE_STATEID LOCKS_HELD, or the other
first then LOCK BAD_STATEID and CLOSE / FREE_STATEID OK, plus the end state
seen from another client. The six-way same-client race
(`one_client_racing_its_own_slots_leaves_no_state_behind`) accepts only the 16
(operation, status) pairs of `LEGAL_UNDER_RACE`, and fails unless every one
occurred. Reading chosen for CLOSE with locks held: RFC 8881 §18.2.3 allows
either freeing them or LOCKS_HELD; this server frees them, so the tests treat
LOCKS_HELD from CLOSE as a failure. Threaded stress: an OPEN that denies is
answered DELAY only while anonymous I/O of file 0 was in flight at some moment
of the OPEN (`judge_delay`); the rate is bounded at half of the deny OPENs of
file 0 and must be above zero in the threaded run. What is NOT forced: the
wire races cannot hold the server between two operations (the seam hooks are
in-crate), so overlap is client-side spans plus branch coverage; the seam
tests T1-T10 force the interleavings themselves.

Seeds. Default: `exact` 40 seeds x 120 steps, `threaded` 40 x 150, `courtesy`
6 x 200 (3 to 5 clients each). `GNFS_SEEDS=400` replaces all three; run once
on E2B (12-21, exact + threaded): 400 seeds each, 192,000 + 240,000 steps, all
invariants held, 1,385 of 11,760 deny OPENs of file 0 delayed (all judged
legal). The 400 is that one run, not the default.

Recovery (12-21). The suite runs a second time with `--recovery` and a courtesy
client present (`the_suite_holds_with_recovery_on_and_a_courtesy_client_present`).
In that configuration all three runners held at 400 seeds each on E2B. It found
two defects the first configuration missed: the SETATTR and OPEN lock-order
deadlock (audit F1, raced by `a_size_setattr_racing_an_open_of_the_same_file_is_answered`)
and a CLOSE that met its own revocation and was told BAD_STATEID instead of
EXPIRED.

Mutants (12-21, E2B; `cargo test -p glidenfs --lib nfs::tests::concurrency`
and `--test concurrency`, each with the one-line change below applied, all red):

| # | Gate | file:line | Change | Red tests |
|---|------|-----------|--------|-----------|
| M1 | share conflict (RFC 8881 §9.7) | `crates/kernels/src/shares.rs:90` | condition replaced by `false` | `t1_a_write_open_between_a_deny_write_open_and_its_read_is_refused`; `two_conflicting_opens_have_exactly_one_winner`; `one_client_racing_its_own_slots_leaves_no_state_behind`; `a_renewing_client_is_never_revoked_and_a_lapsed_one_is`; the three stress tests |
| M2 | read/write byte-range conflict | `crates/glidenfs/src/volume/locks.rs:362` | `(r.write \|\| region.write)` to `(r.write && region.write)` | `lock_racing_close_and_free_stateid_has_only_the_rfc_outcomes`; the three stress tests (no seam test) |
| M3 | a retry of a running request | `crates/kernels/src/session_replay.rs:205` | `Verdict::Delay` to `Verdict::Run` | `t6_a_retry_while_the_original_runs_is_delayed_and_after_it_replayed`; `a_retry_racing_its_original_executes_once` |
| M4 | DESTROY_SESSION with a compound in flight | `crates/glidenfs/src/session.rs:826` | `strong_count` check replaced by `false` | `t7_destroy_session_with_a_compound_in_flight_is_delayed_then_succeeds`; `destroy_session_racing_an_in_flight_compound_loses_nothing` |
| M5 | CLOSE stateid seqid check | `crates/glidenfs/src/volume/open.rs:462` | `state.check(open.id)?;` removed | `t4_close_and_reopen_by_one_open_owner_in_either_order`; `close_racing_a_reopen_by_the_same_owner_keeps_one_consistent_open` |
| M6 | WRITE bumps the change attribute | `crates/glidenfs/src/volume/writeback.rs:367` | `*generation = next;` removed | `t5_write_setattr_size_and_getattr_report_one_snapshot`; the three stress tests |
| M7 | anonymous-I/O share gate | `crates/glidenfs/src/volume/open.rs:149` | guard `false &&` (deny OPEN never takes the write lock) | `t10_open_deny_write_during_an_anonymous_write_is_not_granted`; `concurrent_clients_hold_no_incompatible_state` (no legal DELAY seen) |

Reply stream (12-21, audit F2): after a failed write the connection carries
nothing more. `nfs/tests/dispatch.rs`
`a_reply_that_fails_part_way_is_the_last_bytes_of_the_connection` (real socket;
red before the fix: a later reply arrived inside a torn record as READ data),
`teardown_of_a_stalled_connection_waits_one_send_timeout_and_unpins` (red: 4.6 s
with a 500 ms send timeout and eight writers) and
`after_a_torn_record_neither_replies_nor_callbacks_reach_the_socket`.

Open design questions: none.

## Shared-state map

Threading model (premise): one OS thread per connection (`server.rs` `thread::scope` + `spawn_scoped`), so two clients, or two connections of one client, run COMPOUNDs truly in parallel against one `Volume` (`crates/glidenfs/src/volume.rs`) and one `Sessions` (`session.rs`). Test seams (`nfs/seam.rs`) are thread-local, so a seam hook that runs a second request runs it on the same thread, between two operations of the first: deterministic, but only at points where the first request holds no lock the second needs.

Premise corrections (brief vs code):
- Delegations are never granted (`volume/open.rs:67-84` returns BAD_STATE/NO_GRACE for every delegation claim; `volume/open.rs:317` reply has no delegation). "OPEN racing a delegation recall" has no subject. `session/callback/recall.rs` recalls the *slot window* (CB_RECALL_SLOT), not a file. Replaced by OPEN racing CLOSE / OPEN_DOWNGRADE of the same owner and by SEQUENCE racing the slot-window recall (`recall.rs:159`).
- RELEASE_LOCKOWNER (op 39) is refused (`nfs/decode.rs:149`, NFSv4.0-only). Replaced by LOCK vs LOCKU vs CLOSE vs FREE_STATEID, which are the 4.1 ways a lock owner dies.

Lock order is documented at `volume.rs:302-318` (ranks 1-8). Entries below are guarded by those locks unless noted.

| # | State | Guard (file:line) | Interleaving most likely to break it | Status |
|---|-------|-------------------|--------------------------------------|--------|
| 1 | Open / share table `Volume.opens: HashMap<Other, Open>` | `Mutex`, `volume.rs:331`; OPEN holds it across scan + insert (`open.rs:236-318`), CLOSE (`open.rs:405`), DOWNGRADE (`state.rs:131`) | two OPENs with crossing deny bits; OPEN upgrade (same owner) vs CLOSE with the old stateid; OPEN vs REMOVE (`detached` node) | races.rs `two_conflicting_opens_have_exactly_one_winner`, `close_racing_a_reopen_by_the_same_owner_keeps_one_consistent_open`; stress; seam T1, T4 |
| 2 | Anonymous-I/O share gate `Node.anonymous: RwLock` | `volume.rs:129`; READ/WRITE/SETATTR with special stateid hold `read` for the whole I/O (`open.rs:343`); OPEN with deny or truncate takes `try_write` -> DELAY (`open.rs:140-156`) | anonymous WRITE in flight while another client OPENs deny-write | seam T10 |
| 3 | Lock table `Volume.locks: Vec<Owner>` | `Mutex`, `volume.rs:330`; LOCK takes `opens` then `locks` (`locks.rs:454-455`), LOCKU `locks` only (`locks.rs:331`), CLOSE both (`open.rs:405-420`) | LOCK on an open that a second connection CLOSEs; LOCKU racing LOCK of the same lock owner; FREE_STATEID vs LOCK | races.rs `two_conflicting_locks_have_exactly_one_holder`, `lock_racing_close_and_free_stateid_has_only_the_rfc_outcomes`; stress; seam T2, T3, T9 |
| 4 | Lock-owner pool `lock_share` (rank 8) | `pool::Share::acquire` in LOCK (`locks.rs:483`) | exhaustion while LOCK fails midway: `owners.pop()` (`locks.rs:496`) must undo the push | covered by existing pool tests |
| 5 | Stateid counter `Volume.stateids: AtomicU64` | lock-free `fetch_update` (`state.rs:96`) | wrap would reuse ids; stops at MAX | reviewed, no race |
| 6 | Per-file change attribute and size `Node.generation: Mutex<u64>` | `volume.rs:136`; WRITE holds it across `write_at` and the bump (`writeback.rs:362-371`), SETATTR(size) via `Node::modify` (`volume.rs:176`), `snapshot()` reads metadata under it (`volume.rs:171`) | WRITE vs SETATTR(size) vs GETATTR: size and change must be one snapshot and move together | stress (t file), seam T5 |
| 7 | Unstable-write bookkeeping `Node.pending`, `Node.sync` | `writeback.rs:130-131`; WRITE takes `pending` (unstable) or `sync` then `pending` (stable) (`writeback.rs:380-399`); order `sync` -> `pending` -> `generation` (table row 7) | COMMIT racing an unstable WRITE: the verifier must cover every acked byte | existing writeback tests; stress writes use both stable modes |
| 8 | Resident handle table `Handles` (`objects`, `by_id`, `order`, catalog) | `Mutex`, `volume.rs:329`; eviction `room()` (`cache.rs:176`) only when `strong_count==2` | OPEN pins a node while another request evicts it; LOOKUP of a cold handle racing REMOVE (`resolve` takes the parent `namespace` lock first, `cache.rs:382`) | existing handle tests; stress with 256-node limit pressure |
| 9 | Directory namespace `Node.namespace` + catalog | `Mutex` per directory (`volume.rs:135`); RENAME takes two in handle order (`namespace.rs:541-547`, seam `between_rename_locks`) | two RENAMEs in opposite directions | existing seam test |
| 10 | Reclaim set `Volume.reclaimed` | `Mutex`, `volume.rs:327`, rank 6 leaf | RECLAIM_COMPLETE vs client expiry | existing tests |
| 11 | Grace book `Grace.book` | `Mutex`, `grace.rs:33`; a `Grant` holds it for the whole first/reclaim request, `Ordinary` only while a courtesy client exists (`grace.rs:133-138`) | OPEN of a courtesy client's file by a second client serialises behind the book; reclaim vs ordinary OPEN | existing grace tests |
| 12 | Courtesy / revoked state `courtesy::Table.inner` | `Mutex`, `courtesy.rs:56`; revoke runs inside OPEN/LOCK under `opens`+`locks` (`open.rs:204-212`, `locks.rs:431`) | lease lapse of client A while client B's OPEN/LOCK conflicts with A's state | existing courtesy tests (single thread); stress does not lapse leases |
| 13 | Slot table and replay cache `Session.slots: Box<[Mutex<Slot>]>` | one `Mutex` per slot (`session.rs:212`); `begin` decides under it, sets `Running(serial)` and releases (`session.rs:1190-1289`); `Reservation::finish` / `Drop` re-lock to store the reply (`session.rs:1115`, `1143`) | retry of an executing request: must be DELAY, never a second execution; retry after completion: byte-identical replay; slot-window recall racing admission | races.rs `a_retry_racing_its_original_executes_once`; seam T6; every stress run replays slot 0 |
| 14 | Slot window `Backchannel.window: AtomicU32` + `routes: Mutex<Routes>` | `callback.rs:266-273`; `advance_window` holds the low slot, takes `routes`, then `try_lock`s upper slots (`recall.rs:159-221`) | SEQUENCE admitted under window W while a recall lowers it (seam `after_window_snapshot`) | existing seam test `session_rows.rs:229`; can_advance stall fixed 16b6582 |
| 15 | Client and session registry `Sessions.table: Mutex<Registry>` | `session.rs:143`; `admit` pins the client under it (`lease.rs:182`), `destroy_session` checks `Arc::strong_count` under it (`session.rs:826`) | DESTROY_SESSION while a COMPOUND of the session runs; lease expiry while a pinned client runs; EXCHANGE_ID reboot vs in-flight | races.rs `destroy_session_racing_an_in_flight_compound_loses_nothing`; existing lifecycle tests |
| 16 | Lease `Client.last_renewal: Arc<Mutex<Instant>>` + `Pin` | `session.rs:115`, `lease.rs:34-70`: pinned = extra Arc; final pin renews on drop | expiry scan seeing a client between last op and pin drop | existing `expiry_retires_the_whole_client_only_after_the_last_reply` |
| 17 | Connection bindings `Bindings` | per connection, `&mut`, not shared (`session.rs:149`) | none: one thread per connection | n/a |
| 18 | Callback routes / recall state `Routes`, `Backchannel.advancing`, `lost`, `fault` | `Mutex` + atomics (`callback.rs:266-273`); `can_advance` is lock-free by design (`recall.rs:70`) | forechannel COMPOUND vs callback thread; the can_advance stall | fixed 16b6582; no delegations so only slot recall uses it |
| 19 | Data-descriptor permits `data::Slots` | `AtomicUsize` + `Arc<Permit>` (`data.rs:12-60`); `retain` runs under `opens` | permit transfer on upgrade when another I/O still holds the old Descriptor (`strong_count(old)==1`) | stress (open/close churn, >256 descriptors) |
| 20 | Process pools (`pool.rs`): writeback permits, lock owners, courtesy clients, replay-space `AVAILABLE` | atomics | one export draining another's floor | existing pool tests |

Ranked riskiest ten (tested; the R-labels used in the first version of this map are the wire tests named in the table above: R1 OPEN/OPEN deny = `two_conflicting_opens_have_exactly_one_winner`, R2 LOCK/LOCK = `two_conflicting_locks_have_exactly_one_holder`, R3 LOCK vs CLOSE/FREE_STATEID (same open) = `lock_racing_close_and_free_stateid_has_only_the_rfc_outcomes`, R4 SEQUENCE retry vs original = `a_retry_racing_its_original_executes_once`, R5 DESTROY_SESSION vs in-flight COMPOUND = `destroy_session_racing_an_in_flight_compound_loses_nothing`, R6 CLOSE vs OPEN same owner = `close_racing_a_reopen_by_the_same_owner_keeps_one_consistent_open`), T5 WRITE/SETATTR(size)/GETATTR snapshot, T2 LOCK vs LOCKU across owners, T9 stale lock stateid after another session's LOCK, T10 anonymous I/O vs OPEN deny.

## Concurrent execution on one connection (12-21)

One connection runs its SEQUENCE'd COMPOUNDs on its export's workers
(`rpc/workers.rs`, `nfs/request.rs`); `Session::begin` stays on the reader. Tests:
`crates/glidenfs/src/nfs/tests/dispatch.rs` (real loopback TCP),
`tests/concurrency/races.rs::one_connection_with_every_slot_in_flight_applies_each_write_once`,
`volume/writeback/tests.rs::concurrent_stable_writers_of_one_inode_all_fail_once_a_barrier_failed`.

| # | State | Guard | Status |
|---|-------|-------|--------|
| I1 | Slot Running/Done of one session, driven by two threads | per-slot `Mutex`; the owned `Reservation` moves with the request and records the abort if dropped | `a_retry_behind_its_original_on_one_connection_is_delayed_not_run_twice`, `an_execution_that_never_finishes_leaves_an_uncached_retryable_slot` |
| I2 | Reply order and framing | requests complete in any order (RFC 8881 §2.10.6.2); one writer at a time per `ReplyStream`, and the first failed send ends it | `two_slots_of_one_connection_execute_at_once_and_answer_in_completion_order`, `a_reply_that_fails_part_way_is_the_last_bytes_of_the_connection`, `after_a_torn_record_nothing_more_reaches_the_socket` |
| I3 | `Bindings` | never leave the reader: `RunsOn::Reader` operations run there, workers get no `Connection` | `a_connection_operation_runs_on_the_reader_beside_a_held_request` |
| I4 | Principal | snapshotted per request (`Call.principal`), not read from `Bindings` | step A, existing principal tests |
| I5 | Worker threads | fixed per export, no queue (only a thread on the free stack is handed a job); else the reader runs it | `executing_requests_are_bounded_by_the_workers_plus_the_reader`, `stalled_clients_do_not_multiply_threads` |
| I5a | Which thread | `rpc/placement.rs` alone: the reader runs what can block only after 8 requests with no overlap | `a_connection_with_one_request_at_a_time_keeps_them_on_its_reader`, `the_first_overlap_sends_requests_back_to_the_workers` |
| I6 | A client that never reads | no thread waits to send; its reader stops reading at 32 outstanding | `a_client_that_never_reads_holds_no_worker`, `a_connection_stops_being_read_at_its_budget` |
| I7 | Buffers | one size, pooled per export with a byte limit; larger records refused from the mark | `an_oversized_record_is_refused_before_its_body`, `oversized_records_between_small_requests_do_not_stay_in_memory` |
| I8 | Write failure | `ReplyStream` marks itself dead and shuts the socket; the reader finishes what it admitted | `teardown_of_a_stalled_connection_waits_one_send_timeout_and_unpins` |
| I9 | fsync errseq | `failed` set inside `sync()` under `node.sync`, before release | `concurrent_stable_writers_of_one_inode_all_fail_once_a_barrier_failed` |
| I10 | One connection, every slot in flight | stable WRITEs, then retries with fresh XIDs: each applied once | `one_connection_with_every_slot_in_flight_applies_each_write_once` |
| I14 | krb5i integrity records | serial: the branch returns before `defer`, never offered to a worker | `krb5i/tests.rs` asserts `offered() == 0`; concurrent krb5i OPEN follow-up |
