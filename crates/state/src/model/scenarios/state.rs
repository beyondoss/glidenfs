//! Shares, stateids and byte-range locks.

use super::*;
use Witness::{
    Closed, Downgraded, Expired, Fenced, Freed, IoDenied, LockDenied, Locked, Opened, Revoked,
    ShareDenied, TableFull, Tested, Unlocked,
};

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // Upgrade, downgrade and close against an OPEN that conflicts until the
    // downgrade.
    let mut s = base(
        "share-downgrade",
        2,
        vec![
            call(1, 0, 1, &[open(A, WRITE, 0)]),
            call(0, 1, 1, &[PF0, downgrade(held(1), READ, 0)]),
            call(0, 0, 3, &[PF0, close(held(1))]),
        ],
        &[Opened, ShareDenied, Downgraded, Closed],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(0, 0, 2, &[open(A, BOTH, WRITE)]),
    ];
    s.errors = 1;
    all.push(s);

    // One open-owner opens the same file twice at once, then writes and
    // closes: the descriptors are never closed under its I/O.
    let mut s = base(
        "upgrade",
        1,
        vec![
            call(0, 0, 2, &[open(A, READ, 0)]),
            call(0, 1, 1, &[open(A, WRITE, 0)]),
            after(3, call(0, 0, 3, &[PF0, write_as(held(1)), Op::Commit])),
            after(3, call(0, 1, 2, &[PF0, read(held(1)), close(held(1))])),
        ],
        &[Opened, Closed, Fenced],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, READ, 0)])];
    s.errors = 1;
    all.push(s);

    // Two lock-owners: conflict, LOCKT, a split by LOCKU and a lock to end of
    // file.
    let mut s = base(
        "locks",
        2,
        vec![
            call(0, 0, 2, &[PF0, lock(held(1), 0, 10)]),
            call(1, 0, 2, &[PF0, lock(held(2), 5, u64::MAX)]),
            after(1, call(0, 1, 1, &[PF0, unlock(held(3), 3, 3)])),
            call(1, 1, 1, &[PF0, lock_test(4, 1)]),
        ],
        &[Locked, LockDenied, Unlocked],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(1, 0, 1, &[open(A, BOTH, 0)]),
    ];
    s.errors = 0;
    all.push(s);

    // A lock stateid's life: CLOSE racing LOCK, and FREE_STATEID and
    // TEST_STATEID against LOCKU.
    let mut s = base(
        "lock-life",
        1,
        vec![
            call(0, 0, 3, &[PF0, close(held(1))]),
            call(
                0,
                1,
                2,
                &[PF0, unlock(held(2), 0, u64::MAX), free(StateId::CURRENT)],
            ),
            call(0, 0, 4, &[free(held(2))]),
            call(
                0,
                1,
                3,
                &[test_stateids(&[held(1), held(2), StateId::ANONYMOUS])],
            ),
        ],
        &[Closed, Unlocked, Freed, Tested],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
        call(0, 1, 1, &[PF0, read(held(2))]),
    ];
    s.errors = 0;
    all.push(s);

    // I/O without state against an OPEN that denies it, both ways round.
    let mut s = base(
        "anonymous",
        2,
        vec![
            call(0, 0, 1, &[PF0, write()]),
            call(1, 0, 1, &[PF0, open_fh(READ, BOTH)]),
            call(0, 1, 1, &[PF0, set_size(StateId::ANONYMOUS)]),
        ],
        &[Opened, IoDenied, Fenced],
    );
    s.errors = 1;
    all.push(s);

    // A conflicting LOCK takes a lapsed client's lock, and LOCKT ignores it.
    let mut s = base(
        "lock-courtesy",
        2,
        vec![
            call(1, 0, 2, &[PF0, lock_test(0, 4)]),
            call(1, 1, 1, &[PF0, lock(held(3), 0, 4)]),
            call(0, 1, 1, &[PF0, unlock(held(2), 0, 4)]),
        ],
        &[Revoked, Expired, Witness::Courtesy, Locked],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
        call(1, 0, 1, &[open(A, BOTH, 0)]),
    ];
    s.ticks = &[10];
    s.recovery = Some(&[]);
    s.errors = 1;
    all.push(s);

    // A lapsed client loses a lock. It then does what the Linux client does:
    // tests its opens, frees the revoked one alone, and locks another file.
    // `mut_revoke_lock_alone` and `mut_free_keeps_locks`.
    let mut s = base(
        "lock-lost",
        2,
        vec![
            call(1, 1, 1, &[PF0, lock(held(3), 0, 4)]),
            after(
                1,
                call(
                    0,
                    1,
                    1,
                    &[
                        test_stateids(&[held(1)]),
                        free(held(1)),
                        PF1,
                        lock(held(4), 0, 4),
                    ],
                ),
            ),
        ],
        &[Revoked, Freed, Tested, Locked],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
        call(1, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 3, &[open(B, BOTH, 0)]),
    ];
    s.ticks = &[10];
    s.errors = 1;
    all.push(s);

    // Every place in the stateid table held by a live client's open: the next
    // OPEN gets an answer that ends.
    let mut s = base(
        "states-full",
        2,
        vec![
            call(1, 0, 1, &[open(A, READ, 0)]),
            call(1, 1, 1, &[PF1, open_fh(READ, 0)]),
        ],
        &[TableFull],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(0, 0, 2, &[open(B, READ, 0)]),
    ];
    s.limits.states = limit(2, 2);
    all.push(s);

    all
}
