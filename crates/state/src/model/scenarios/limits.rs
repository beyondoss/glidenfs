//! Caps, the recovery record's rules and the rules added with the switch:
//! each scenario with the fault that takes its rule away.

use super::*;
use crate::model::world::bit;
use Witness::{
    BadStateid, ClientGone, Created, FileOpen, Freed, LockDenied, LockRange, Locked, OpenFailed,
    Opened, RangeBound, RecallWaits, Recalled, Reclaimed, Replaced, Revoked, ShareDenied,
    TableFull, Unlocked, Written,
};
use glidenfs_kernels::grace::Kind;

/// More under a lock stateid the client holds.
fn relock(stateid: StateId, offset: u64, length: u64) -> Op {
    Op::Lock {
        locker: Locker::Existing(stateid),
        offset,
        length,
        write: true,
        reclaim: false,
    }
}

/// A stateid as it was before its last change.
fn earlier(other: u64) -> StateId {
    StateId { seq: 1, other }
}

const RECLAIMABLE: &[(u8, Kind)] = &[(0, Kind::Eligible), (1, Kind::Eligible)];

/// The caps on opens and lock states. `mut_no_open_cap`,
/// `mut_upgrade_charged`, `mut_no_lock_cap`, `mut_full_lock_delays`.
fn caps(all: &mut Vec<Scenario>) {
    // One open is all there is: its owner may still upgrade it.
    let mut s = base(
        "opens-capped",
        2,
        vec![
            call(0, 0, 2, &[open(A, WRITE, 0)]),
            call(1, 0, 1, &[open(B, READ, 0)]),
        ],
        &[Opened, TableFull],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, READ, 0)])];
    s.limits.opens = 1;
    s.errors = 1;
    all.push(s);

    let holding = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
        call(1, 0, 1, &[open(A, BOTH, 0)]),
    ];
    // Another client's lock state is the only one: waiting cures nothing.
    let mut s = base(
        "lock-states-capped",
        2,
        vec![call(1, 0, 2, &[PF0, lock(held(3), 10, 2)])],
        &[TableFull],
    );
    s.setup = holding.clone();
    s.limits.lock_states = 1;
    s.errors = 0;
    all.push(s);

    // The same once its holder is dead: it makes room.
    let mut s = base(
        "lock-states-dead",
        2,
        vec![call(1, 0, 2, &[PF0, lock(held(3), 10, 2)])],
        &[TableFull, Locked],
    );
    s.setup = holding;
    s.limits.lock_states = 1;
    s.ticks = &[10];
    s.errors = 0;
    all.push(s);
}

/// One range to a lock state. `mut_no_range_bound`, `mut_unlock_past_bound`.
fn ranges(all: &mut Vec<Scenario>) {
    // A second is DELAY, a split is LOCK_RANGE,
    // and a neighbour that joins needs no room.
    let mut s = base(
        "range-bound",
        1,
        vec![
            call(0, 0, 3, &[PF0, relock(held(2), 8, 2)]),
            call(0, 1, 1, &[PF0, unlock(held(2), 1, 1)]),
            after(3, call(0, 0, 4, &[PF0, relock(held(2), 4, 4)])),
        ],
        &[RangeBound, LockRange, Locked],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
    ];
    s.limits.ranges_per_state = 1;
    s.errors = 0;
    all.push(s);

    // The export's one range is taken. A neighbour that joins it needs no
    // room; a split does. `mut_ranges_worst_case`, `mut_unlock_past_table`.
    let mut s = base(
        "ranges-full",
        1,
        vec![
            call(0, 0, 3, &[PF0, relock(held(2), 4, 4)]),
            call(0, 1, 1, &[PF0, unlock(held(2), 1, 1)]),
        ],
        &[Locked, LockRange],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
    ];
    s.limits.ranges = limit(1, 1);
    s.errors = 0;
    all.push(s);

    let mut s = base(
        "unlock-split",
        1,
        vec![call(0, 0, 3, &[PF0, unlock(held(2), 0, 4)])],
        &[Unlocked],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
    ];
    s.limits.ranges_per_state = 1;
    s.errors = 0;
    all.push(s);
}

/// The recovery book's places (§18.36): one client records, another asks.
/// `mut_book_unchecked`, `mut_book_keeps_dead`.
fn book(all: &mut Vec<Scenario>) {
    // `id` is what EXCHANGE_ID answers: it follows the setup calls.
    let second = |id| {
        vec![
            bare(1, exchange(1, 1)),
            after(1, bare(1, create_session(ClientId(id)))),
        ]
    };
    let mut s = base("book-full", 1, second(110), &[TableFull]);
    s.recovery = Some(&[]);
    s.limits.records = 1;
    s.crashes = 0;
    all.push(s);

    // The one that records is dead, its state kept: its place is given up.
    let mut s = base("book-dead", 1, second(111), &[Created]);
    s.recovery = Some(&[]);
    s.setup = vec![call(0, 0, 1, &[open(A, BOTH, 0)])];
    s.limits.records = 1;
    s.ticks = &[10];
    s.crashes = 0;
    all.push(s);
}

/// What the recovery record may say, and when it is written.
fn records(all: &mut Vec<Scenario>) {
    // A client only ever refused is never put on record.
    // `mut_record_for_refused`.
    let mut s = base(
        "refused-unrecorded",
        2,
        vec![
            call(1, 0, 1, &[open(A, WRITE, 0)]),
            call(1, 1, 1, &[PF0, open_fh(WRITE, 0)]),
            after(1, call(1, 0, 2, &[open(NEW, READ, 0)])),
        ],
        &[ShareDenied],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, WRITE, WRITE)])];
    s.recovery = Some(&[]);
    s.unrecorded = bit(1);
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // The taker is on record before anything is taken.
    // `mut_records_first_never`.
    let mut s = base(
        "recorded-then-taken",
        2,
        vec![call(1, 0, 1, &[open(A, WRITE, 0)])],
        &[Revoked, Opened],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, READ, WRITE)])];
    s.recovery = Some(&[]);
    s.ticks = &[10];
    s.errors = 1;
    all.push(s);
}

/// The same when the holder's loss is already on record, so no forfeit comes
/// first: client 1 takes one file of the dead client, client 2 the other.
/// `mut_take_before_record`.
fn taken_again(all: &mut Vec<Scenario>) {
    let mut s = base(
        "recorded-then-taken-again",
        3,
        vec![
            call(1, 0, 1, &[open(A, WRITE, 0)]),
            call(2, 0, 1, &[open(B, WRITE, 0)]),
        ],
        &[Revoked, Opened],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, WRITE)]),
        call(0, 0, 2, &[open(B, READ, WRITE)]),
    ];
    s.recovery = Some(&[]);
    s.ticks = &[10];
    s.errors = 0;
    all.push(s);
}

/// A client that lost an open, acknowledged it, and is then refused a lock
/// under another: the refusal does not put it back on record.
/// `mut_record_for_refused_lock`.
fn refused_lock(all: &mut Vec<Scenario>) {
    let mut s = base(
        "refused-lock-unrecorded",
        2,
        vec![
            call(1, 0, 3, &[open(A, WRITE, 0)]),
            after(1, call(0, 0, 3, &[free(held(1))])),
            after(2, call(0, 0, 4, &[PF1, lock(held(2), 0, 4)])),
        ],
        &[Revoked, Freed, LockDenied],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, WRITE)]),
        call(0, 0, 2, &[open(B, BOTH, 0)]),
        call(1, 0, 1, &[open(B, BOTH, 0)]),
        call(1, 0, 2, &[PF1, lock(held(3), 0, 4)]),
    ];
    s.recovery = Some(&[]);
    s.ticks = &[10];
    s.refused_after_loss = bit(0);
    s.errors = 0;
    s.crashes = 0;
    all.push(s);
}

/// Reclaim authority that no grant stands behind, and a record that goes.
fn authority(all: &mut Vec<Scenario>) {
    // A first OPEN the disk fails leaves no right to reclaim.
    // `mut_no_demote`.
    let mut s = base(
        "failed-first-open",
        1,
        vec![call(0, 0, 1, &[PF0, open_fh(READ, 0)])],
        &[Opened, OpenFailed],
    );
    s.recovery = Some(&[]);
    s.ungranted = bit(0);
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // Two first OPENs at once, one of which fails: the other's grant keeps
    // its right. `mut_demote_beside_requests`, `mut_demote_beside_state`.
    let mut s = base(
        "failed-first-open-beside",
        1,
        vec![
            call(0, 0, 1, &[PF0, open_fh(READ, 0)]),
            call(0, 1, 1, &[PF1, open_fh(READ, 0)]),
        ],
        &[Opened, OpenFailed],
    );
    s.recovery = Some(&[]);
    s.ungranted = bit(0);
    s.errors = 2;
    s.crashes = 0;
    all.push(s);

    // A record deleted during grace ends the wait for it.
    // `mut_grace_waits_for_deleted`.
    let mut s = base(
        "grace-deleted",
        1,
        vec![
            call(0, 0, 1, &[destroy_session(0)]),
            after(
                1,
                bare(
                    0,
                    Op::DestroyClientId {
                        client: ClientId(100),
                    },
                ),
            ),
        ],
        &[ClientGone],
    );
    s.recovery = Some(&[(0, Kind::Eligible)]);
    s.complete = false;
    s.errors = 1;
    s.crashes = 0;
    all.push(s);
}

/// Grace progress. A reclaim at the last moment leaves time for the next,
/// but not past the deadline and one lease. `mut_progress_one_unit`,
/// `mut_grace_unbounded`.
fn progress(all: &mut Vec<Scenario>) {
    let mut s = base(
        "grace-progress",
        2,
        vec![
            call(0, 0, 1, &[PF0, reclaim_open(READ, 0)]),
            call(1, 0, 1, &[PF1, reclaim_open(READ, 0)]),
        ],
        &[Reclaimed],
    );
    s.recovery = Some(RECLAIMABLE);
    s.complete = false;
    s.ticks = &[9, 1];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    let mut s = base(
        "grace-bounded",
        2,
        vec![
            call(0, 0, 1, &[PF0, reclaim_open(READ, 0)]),
            call(0, 1, 1, &[PF1, reclaim_open(READ, 0)]),
            call(1, 0, 1, &[PF0, reclaim_open(READ, 0)]),
        ],
        &[Reclaimed],
    );
    s.recovery = Some(RECLAIMABLE);
    s.complete = false;
    s.limits.lease = 2;
    s.ticks = &[1, 1, 1, 1];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);
}

/// Sessions, slots, share modes and stateids.
fn others(all: &mut Vec<Scenario>) {
    // A restarted client on a full table gets its old session's room.
    // `mut_no_replaced_room`.
    let mut s = base(
        "reboot-full",
        1,
        vec![
            bare(0, exchange(0, 2)),
            after(1, bare(0, create_session(ClientId(110)))),
        ],
        &[Replaced],
    );
    s.limits.sessions = limit(1, 1);
    all.push(s);

    // CB_RECALL_SLOT gives slots back, but not one that runs.
    // `mut_recall_running`.
    let mut s = base(
        "slot-recall",
        1,
        vec![
            call(0, 0, 1, &[PF0, write()]),
            call(0, 1, 1, &[PF0, write()]),
        ],
        &[Recalled, RecallWaits, Written],
    );
    s.recalls = 1;
    s.retries = 1;
    all.push(s);

    // REMOVE, RENAME over and a truncating OPEN against another client's
    // deny WRITE. `mut_remove_ignores_deny`, `mut_truncate_unwidened`.
    let mut s = base(
        "deny-destroys",
        2,
        vec![
            call(1, 0, 1, &[remove(A)]),
            call(1, 1, 1, &[rename(B, A)]),
            call(1, 0, 2, &[create_truncate(A, READ, 0)]),
        ],
        &[FileOpen, ShareDenied],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, READ, WRITE)])];
    s.errors = 1;
    all.push(s);

    // An earlier seqid of a stateid of another file or another type is not
    // old but bad (§8.2.4). `mut_seqid_before_type`.
    let mut s = base(
        "stale-of-another",
        1,
        vec![
            call(0, 0, 3, &[PF1, close(earlier(1))]),
            call(0, 1, 1, &[PF0, unlock(earlier(1), 0, 1)]),
        ],
        &[BadStateid],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(0, 0, 2, &[open(A, WRITE, 0)]),
    ];
    s.errors = 0;
    all.push(s);
}

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();
    caps(&mut all);
    book(&mut all);
    ranges(&mut all);
    records(&mut all);
    taken_again(&mut all);
    authority(&mut all);
    refused_lock(&mut all);
    progress(&mut all);
    others(&mut all);
    all
}
