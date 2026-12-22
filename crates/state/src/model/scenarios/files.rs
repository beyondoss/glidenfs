//! Reservations across files and directories.

use super::*;
use Witness::{
    Committed, Fenced, Removed, Renamed, Restarted, Revoked, TableFull, TimedOut, TooLate,
    Truncated, Undone, Withdrawn, Written,
};

pub fn scenarios() -> Vec<Scenario> {
    let mut all = vec![
        // OPEN(create) with truncate over an existing file, against an opener
        // that denies writing and a remove.
        base(
            "open-truncate",
            3,
            vec![
                call(0, 0, 1, &[create_truncate(A, 2, 0)]),
                call(1, 0, 1, &[open(A, 1, 2)]),
                call(2, 0, 1, &[remove(A)]),
            ],
            &[Truncated, Removed, Restarted, Fenced],
        ),
        // RENAME over a target across directories, against the opposite RENAME
        // and an OPEN that holds the target against writing.
        base(
            "rename-across",
            3,
            vec![
                call(0, 0, 1, &[rename(A, B)]),
                call(1, 0, 1, &[rename(B, A)]),
                call(2, 0, 1, &[open(B, 1, 2)]),
            ],
            &[Renamed, Restarted, Fenced],
        ),
        // A create fails late, beside a LOOKUP and a second create.
        base(
            "undo",
            3,
            vec![
                call(0, 0, 1, &[create(NEW)]),
                call(
                    1,
                    0,
                    1,
                    &[Op::Lookup {
                        dir: NEW.0,
                        name: NEW.1,
                    }],
                ),
                call(2, 0, 1, &[create_truncate(NEW, 2, 0)]),
            ],
            &[Undone, Fenced],
        ),
    ];

    // Two OPENs whose share modes conflict, running at once.
    all.push(base(
        "open-share",
        3,
        vec![
            call(0, 0, 1, &[open(A, 2, 0)]),
            call(1, 0, 1, &[open(A, 1, 2)]),
            call(2, 0, 1, &[rename(B, A)]),
        ],
        &[Renamed, Restarted],
    ));

    // REMOVE of a file another client has open, while it writes, commits and
    // closes in COMPOUNDs.
    let mut s = base(
        "remove-open",
        2,
        vec![
            call(0, 0, 1, &[remove(A)]),
            call(1, 1, 1, &[PF0, write_as(held(1)), Op::Commit]),
            call(1, 0, 2, &[PF0, close(held(1))]),
        ],
        &[Removed, Committed, Fenced],
    );
    s.setup = vec![call(1, 0, 1, &[open(A, 3, 0)])];
    all.push(s);

    // COMMIT beside concurrent writes.
    let mut s = base(
        "commit",
        2,
        vec![
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            call(1, 1, 1, &[PF0, write_as(held(2))]),
            after(1, call(0, 0, 2, &[PF0, Op::Commit])),
            after(2, call(1, 0, 2, &[PF0, Op::Commit])),
        ],
        &[Committed, Fenced],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, 2, 0)]),
        call(1, 0, 1, &[open(A, 2, 0)]),
    ];
    all.push(s);

    // Waiters reach their deadlines.
    let mut s = base(
        "deadline",
        3,
        vec![
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            call(1, 0, 1, &[create_truncate(A, 2, 0)]),
            call(2, 0, 1, &[remove(A)]),
            after(1, call(0, 0, 2, &[PF0, Op::Commit])),
        ],
        &[TimedOut],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, 2, 0)])];
    s.timeouts = 2;
    all.push(s);

    // The connection's reader withdraws a READ another request is in the way
    // of (`Core::run`), and the COMPOUND runs again on a worker.
    let mut s = base(
        "withdraw",
        2,
        vec![
            call(0, 1, 1, &[PF0, read(held(1))]),
            call(0, 0, 2, &[PF0, write_sync(held(1))]),
            call(1, 0, 1, &[PF0, set_size(StateId::ANONYMOUS)]),
        ],
        &[Withdrawn, TooLate, Written],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, 3, 0)])];
    s.readers = 1;
    all.push(s);

    // A full open table refuses before any effect.
    let mut s = base(
        "opens-full",
        2,
        vec![
            call(0, 0, 1, &[create_truncate(A, 2, 0)]),
            call(1, 0, 1, &[create_truncate(B, 2, 0)]),
        ],
        &[Truncated, TableFull],
    );
    s.limits.states = limit(1, 1);
    all.push(s);

    // Three clients at once, with expiry, a deadline and a retry.
    let mut s = base(
        "mixed",
        3,
        vec![
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            after(1, call(0, 0, 2, &[PF0, Op::Commit])),
            call(1, 0, 1, &[rename(B, A)]),
            call(2, 0, 1, &[create_truncate(A, 2, 2)]),
        ],
        &[Revoked, Renamed, Committed, Truncated, Fenced, TimedOut],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, 2, 2)])];
    s.ticks = &[10];
    s.timeouts = 1;
    s.retries = 1;
    all.push(s);

    all
}
