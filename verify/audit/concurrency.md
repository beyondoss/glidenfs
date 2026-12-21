# Obligation audit: concurrency

Lane `concurrency`. Result: no product bug found. The shared state below was
mapped from the code, and the riskiest interleavings plus a seeded multi-client
stress now run against it. Tests: `crates/glidenfs/tests/concurrency/`
(`races.rs` wire races on real threads, `stress.rs` seeded stress) and
`crates/glidenfs/src/nfs/tests/concurrency.rs` (deterministic seam
interleavings). One test-only seam, `seam::mid_anonymous_io`, was added.

Mutants killed (one-line production changes, each red in at least one of the
tests above): share conflict ignored, read-lock conflict ignored, a running
retry re-executed, DESTROY_SESSION ignoring an in-flight compound, CLOSE
skipping the seqid check, WRITE skipping the change bump, anonymous-I/O gate
off.

Open design questions: none.

## Shared-state map

Threading model (premise): one OS thread per connection (`server.rs` `thread::scope` + `spawn_scoped`), so two clients, or two connections of one client, run COMPOUNDs truly in parallel against one `Volume` (`crates/glidenfs/src/volume.rs`) and one `Sessions` (`session.rs`). Test seams (`nfs/seam.rs`) are thread-local, so a seam hook that runs a second request runs it on the same thread, between two operations of the first: deterministic, but only at points where the first request holds no lock the second needs.

Premise corrections (brief vs code):
- Delegations are never granted (`volume/open.rs:67-84` returns BAD_STATE/NO_GRACE for every delegation claim; `volume/open.rs:317` reply has no delegation). "OPEN racing a delegation recall" has no subject. `session/callback/recall.rs` recalls the *slot window* (CB_RECALL_SLOT), not a file. Replaced by OPEN racing CLOSE / OPEN_DOWNGRADE of the same owner and by SEQUENCE racing the slot-window recall (`recall.rs:159`).
- RELEASE_LOCKOWNER (op 39) is refused (`nfs/decode.rs:149`, NFSv4.0-only). Replaced by LOCK vs LOCKU vs CLOSE vs FREE_STATEID, which are the 4.1 ways a lock owner dies.

Lock order is documented at `volume.rs:302-318` (ranks 1-8). Entries below are guarded by those locks unless noted.

| # | State | Guard (file:line) | Interleaving most likely to break it | Status |
|---|-------|-------------------|--------------------------------------|--------|
| 1 | Open / share table `Volume.opens: HashMap<Other, Open>` | `Mutex`, `volume.rs:331`; OPEN holds it across scan + insert (`open.rs:236-318`), CLOSE (`open.rs:405`), DOWNGRADE (`state.rs:131`) | two OPENs with crossing deny bits; OPEN upgrade (same owner) vs CLOSE with the old stateid; OPEN vs REMOVE (`detached` node) | races.rs R1, R5; stress; seam T1, T4 |
| 2 | Anonymous-I/O share gate `Node.anonymous: RwLock` | `volume.rs:129`; READ/WRITE/SETATTR with special stateid hold `read` for the whole I/O (`open.rs:343`); OPEN with deny or truncate takes `try_write` -> DELAY (`open.rs:140-156`) | anonymous WRITE in flight while another client OPENs deny-write | seam T10 |
| 3 | Lock table `Volume.locks: Vec<Owner>` | `Mutex`, `volume.rs:330`; LOCK takes `opens` then `locks` (`locks.rs:454-455`), LOCKU `locks` only (`locks.rs:331`), CLOSE both (`open.rs:405-420`) | LOCK on an open that a second connection CLOSEs; LOCKU racing LOCK of the same lock owner; FREE_STATEID vs LOCK | races.rs R3 (lock vs close), stress, seam T2, T3, T9 |
| 4 | Lock-owner pool `lock_share` (rank 8) | `pool::Share::acquire` in LOCK (`locks.rs:483`) | exhaustion while LOCK fails midway: `owners.pop()` (`locks.rs:496`) must undo the push | covered by existing pool tests |
| 5 | Stateid counter `Volume.stateids: AtomicU64` | lock-free `fetch_update` (`state.rs:96`) | wrap would reuse ids; stops at MAX | reviewed, no race |
| 6 | Per-file change attribute and size `Node.generation: Mutex<u64>` | `volume.rs:136`; WRITE holds it across `write_at` and the bump (`writeback.rs:362-371`), SETATTR(size) via `Node::modify` (`volume.rs:176`), `snapshot()` reads metadata under it (`volume.rs:171`) | WRITE vs SETATTR(size) vs GETATTR: size and change must be one snapshot and move together | stress (t file), seam T5 |
| 7 | Unstable-write bookkeeping `Node.pending`, `Node.sync` | `writeback.rs:130-131`; WRITE takes `pending` (unstable) or `sync` then `pending` (stable) (`writeback.rs:380-399`); order `sync` -> `pending` -> `generation` (table row 7) | COMMIT racing an unstable WRITE: the verifier must cover every acked byte | existing writeback tests; stress writes use both stable modes |
| 8 | Resident handle table `Handles` (`objects`, `by_id`, `order`, catalog) | `Mutex`, `volume.rs:329`; eviction `room()` (`cache.rs:176`) only when `strong_count==2` | OPEN pins a node while another request evicts it; LOOKUP of a cold handle racing REMOVE (`resolve` takes the parent `namespace` lock first, `cache.rs:382`) | existing handle tests; stress with 256-node limit pressure |
| 9 | Directory namespace `Node.namespace` + catalog | `Mutex` per directory (`volume.rs:135`); RENAME takes two in handle order (`namespace.rs:541-547`, seam `between_rename_locks`) | two RENAMEs in opposite directions | existing seam test |
| 10 | Reclaim set `Volume.reclaimed` | `Mutex`, `volume.rs:327`, rank 6 leaf | RECLAIM_COMPLETE vs client expiry | existing tests |
| 11 | Grace book `Grace.book` | `Mutex`, `grace.rs:33`; a `Grant` holds it for the whole first/reclaim request, `Ordinary` only while a courtesy client exists (`grace.rs:133-138`) | OPEN of a courtesy client's file by a second client serialises behind the book; reclaim vs ordinary OPEN | existing grace tests |
| 12 | Courtesy / revoked state `courtesy::Table.inner` | `Mutex`, `courtesy.rs:56`; revoke runs inside OPEN/LOCK under `opens`+`locks` (`open.rs:204-212`, `locks.rs:431`) | lease lapse of client A while client B's OPEN/LOCK conflicts with A's state | existing courtesy tests (single thread); stress does not lapse leases |
| 13 | Slot table and replay cache `Session.slots: Box<[Mutex<Slot>]>` | one `Mutex` per slot (`session.rs:212`); `begin` decides under it, sets `Running(serial)` and releases (`session.rs:1190-1289`); `Reservation::finish` / `Drop` re-lock to store the reply (`session.rs:1115`, `1143`) | retry of an executing request: must be DELAY, never a second execution; retry after completion: byte-identical replay; slot-window recall racing admission | races.rs R4; seam T6; every stress run replays slot 0 |
| 14 | Slot window `Backchannel.window: AtomicU32` + `routes: Mutex<Routes>` | `callback.rs:266-273`; `advance_window` holds the low slot, takes `routes`, then `try_lock`s upper slots (`recall.rs:159-221`) | SEQUENCE admitted under window W while a recall lowers it (seam `after_window_snapshot`) | existing seam test `session_rows.rs:229`; can_advance stall fixed 16b6582 |
| 15 | Client and session registry `Sessions.table: Mutex<Registry>` | `session.rs:143`; `admit` pins the client under it (`lease.rs:182`), `destroy_session` checks `Arc::strong_count` under it (`session.rs:826`) | DESTROY_SESSION while a COMPOUND of the session runs; lease expiry while a pinned client runs; EXCHANGE_ID reboot vs in-flight | races.rs R5; existing lifecycle tests |
| 16 | Lease `Client.last_renewal: Arc<Mutex<Instant>>` + `Pin` | `session.rs:115`, `lease.rs:34-70`: pinned = extra Arc; final pin renews on drop | expiry scan seeing a client between last op and pin drop | existing `expiry_retires_the_whole_client_only_after_the_last_reply` |
| 17 | Connection bindings `Bindings` | per connection, `&mut`, not shared (`session.rs:149`) | none: one thread per connection | n/a |
| 18 | Callback routes / recall state `Routes`, `Backchannel.advancing`, `lost`, `fault` | `Mutex` + atomics (`callback.rs:266-273`); `can_advance` is lock-free by design (`recall.rs:70`) | forechannel COMPOUND vs callback thread; the can_advance stall | fixed 16b6582; no delegations so only slot recall uses it |
| 19 | Data-descriptor permits `data::Slots` | `AtomicUsize` + `Arc<Permit>` (`data.rs:12-60`); `retain` runs under `opens` | permit transfer on upgrade when another I/O still holds the old Descriptor (`strong_count(old)==1`) | stress (open/close churn, >256 descriptors) |
| 20 | Process pools (`pool.rs`): writeback permits, lock owners, courtesy clients, replay-space `AVAILABLE` | atomics | one export draining another's floor | existing pool tests |

Ranked riskiest ten (tested; see results in the lane report): R1 OPEN/OPEN deny, R2 LOCK/LOCK, R3 LOCK vs CLOSE (same open), R4 SEQUENCE retry vs original, R5 DESTROY_SESSION vs in-flight COMPOUND, R6 CLOSE vs OPEN same owner, T5 WRITE/SETATTR(size)/GETATTR snapshot, T2 LOCK vs LOCKU across owners, T9 stale lock stateid after another session's LOCK, T10 anonymous I/O vs OPEN deny.
