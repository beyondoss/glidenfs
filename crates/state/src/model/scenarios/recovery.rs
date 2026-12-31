//! Restart: the grace period, reclaim and RECLAIM_COMPLETE.

use super::*;
use Witness::{
    Crashed, GraceOver, InGrace, IoInGrace, Locked, NoGrace, Opened, Reclaimed, Revoked,
};
use glidenfs_kernels::grace::Kind;

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // Client 0 may reclaim; client 1 lost state before the restart and may
    // not. New opens wait for grace to end, by RECLAIM_COMPLETE or the
    // deadline.
    let mut s = base(
        "reclaim",
        2,
        vec![
            call(0, 0, 1, &[PF0, reclaim_open(WRITE, WRITE)]),
            after(1, call(0, 0, 2, &[Op::ReclaimComplete])),
            call(1, 0, 1, &[PF0, reclaim_open(WRITE, 0)]),
            call(1, 0, 2, &[Op::ReclaimComplete]),
            call(1, 1, 1, &[open(B, WRITE, 0)]),
            call(1, 1, 2, &[PF0, write()]),
        ],
        &[Reclaimed, NoGrace, InGrace, GraceOver, Opened],
    );
    s.recovery = Some(&[(0, Kind::Eligible), (1, Kind::Participant)]);
    s.complete = false;
    s.ticks = &[10];
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // Both may reclaim: an open and a lock under it, and a second reclaimer
    // that collides.
    let mut s = base(
        "reclaim-locks",
        2,
        vec![
            call(
                0,
                0,
                1,
                &[
                    PF0,
                    reclaim_open(BOTH, 0),
                    Op::Lock {
                        locker: Locker::New {
                            open: StateId::CURRENT,
                            owner: owner(),
                        },
                        offset: 0,
                        length: 4,
                        write: true,
                        reclaim: true,
                        held: false,
                    },
                    Op::ReclaimComplete,
                ],
            ),
            call(
                1,
                0,
                1,
                &[PF0, reclaim_open(READ, WRITE), Op::ReclaimComplete],
            ),
        ],
        &[Reclaimed, Locked, Witness::ReclaimConflict],
    );
    s.recovery = Some(&[(0, Kind::Eligible), (1, Kind::Eligible)]);
    s.complete = false;
    s.ticks = &[10];
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // Client 1 sleeps through the restart: client 0's I/O under what it
    // reclaimed runs, open or lock stateid; I/O under no state and a change
    // of who may open wait. A client 1 that wakes to claim a deny collides
    // with the open, whatever was written under it. `mut_grace_held_waits`,
    // `mut_grace_no_state_runs`, `mut_attrs_in_grace`.
    let mut s = base(
        "grace-sleeper",
        2,
        vec![
            call(
                0,
                0,
                1,
                &[
                    PF0,
                    reclaim_open(BOTH, 0),
                    write_as(StateId::CURRENT),
                    set_size(StateId::CURRENT),
                    Op::Lock {
                        locker: Locker::New {
                            open: StateId::CURRENT,
                            owner: owner(),
                        },
                        offset: 0,
                        length: 4,
                        write: true,
                        reclaim: true,
                        held: false,
                    },
                    read(StateId::CURRENT),
                ],
            ),
            call(0, 1, 1, &[PF0, write()]),
            call(
                1,
                0,
                1,
                &[PF0, reclaim_open(READ, WRITE), Op::ReclaimComplete],
            ),
        ],
        &[IoInGrace, InGrace, Reclaimed, Witness::ReclaimConflict],
    );
    s.recovery = Some(&[(0, Kind::Eligible), (1, Kind::Eligible)]);
    s.complete = false;
    s.ticks = &[10];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // With the mode or an owner, a size change under a reclaimed open waits:
    // a reclaim asks who may open. `mut_grace_size_and_access`.
    let mut s = base(
        "grace-sleeper-mode",
        2,
        vec![call(
            0,
            0,
            1,
            &[
                PF0,
                reclaim_open(BOTH, 0),
                Op::SetAttr {
                    stateid: StateId::CURRENT,
                    sets: crate::op::Sets::SizeAndAccess,
                },
            ],
        )],
        &[Reclaimed, InGrace],
    );
    s.recovery = Some(&[(0, Kind::Eligible), (1, Kind::Eligible)]);
    s.complete = false;
    s.ticks = &[10];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // A conflicting OPEN ends a lapsed client, then the server restarts at
    // any point: the loser may not reclaim.
    let mut s = base(
        "ended-restart",
        2,
        vec![
            call(1, 0, 1, &[open(A, WRITE, 0)]),
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            restarted(call(0, 0, 1, &[PF0, reclaim_open(WRITE, WRITE)])),
            // What the ended client still sends is refused.
            call(0, 2, 2, &[open(B, READ, 0)]),
        ],
        &[Revoked, Crashed],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, WRITE, WRITE)])];
    s.recovery = Some(&[]);
    s.ticks = &[10];
    s.errors = 1;
    all.push(s);

    // Both may reclaim. The server is killed and started with a grant that
    // leaves client 1 out, or with both again: client 0 reclaims either way,
    // and client 1, once left out, never does.
    let mut s = base(
        "regrant",
        2,
        vec![
            restarted(call(0, 0, 1, &[PF0, reclaim_open(WRITE, 0)])),
            Spec {
                epoch: 2,
                ..call(1, 0, 1, &[PF0, reclaim_open(WRITE, 0)])
            },
        ],
        &[Crashed, Reclaimed, NoGrace, Witness::Regranted],
    );
    s.recovery = Some(&[(0, Kind::Eligible), (1, Kind::Eligible)]);
    s.complete = false;
    s.grants = &[0b01, 0b11];
    s.ticks = &[10];
    s.errors = 0;
    s.crashes = 2;
    all.push(s);

    all.extend(resumes());
    all
}

/// A planned restart: stop, start with the saved state, and every start that
/// must not load it. `resume_*.patch`.
fn resumes() -> Vec<Scenario> {
    let mut all = Vec::new();

    // Client 0 holds an open that denies writes and a lock, client 1 an
    // open. After any start, client 1 still cannot write what 0 denied.
    let mut s = base(
        "resume",
        2,
        vec![
            call(1, 0, 1, &[PF0, write()]),
            restarted(call(1, 1, 1, &[open(A, WRITE, 0)])),
            restarted(call(0, 0, 1, &[PF0, write_as(held(1))])),
        ],
        &[
            Witness::Resumed,
            Witness::ImageRefused,
            Witness::ResumeRefused,
            Witness::ResumeDropped,
        ],
    );
    s.setup = vec![
        call(
            0,
            0,
            1,
            &[open(A, WRITE, WRITE), lock(StateId::CURRENT, 0, 4)],
        ),
        call(1, 0, 1, &[open(B, READ, 0)]),
    ];
    s.recovery = Some(&[]);
    s.stops = 2;
    s.errors = 2;
    all.push(s);

    // A file is removed while open, before the stop. Its holder then does
    // what the Linux client does: tests its opens, frees the revoked one
    // alone, and locks another file. `mut_free_keeps_locks`,
    // `mut_revoked_uncounted` and `mut_resume_gone_not_saved`.
    let mut s = base(
        "resume-lost",
        1,
        vec![restarted(call(
            0,
            0,
            1,
            &[
                test_stateids(&[held(1)]),
                free(held(1)),
                PF1,
                lock(held(3), 0, 4),
            ],
        ))],
        &[
            Witness::Resumed,
            Witness::ResumeRevoked,
            Witness::Tested,
            Witness::Freed,
            Witness::Locked,
        ],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
        call(0, 0, 3, &[open(B, BOTH, 0)]),
        call(0, 0, 4, &[remove(A)]),
    ];
    s.stops = 1;
    s.errors = 1;
    all.push(s);

    // A file is removed while open, and after the restart its holder's next
    // OPEN fails on the disk, then succeeds: what it is then given it may
    // reclaim, the loss unacknowledged.
    let mut s = base(
        "resume-lost-failed-open",
        1,
        vec![
            restarted(call(0, 0, 1, &[PF1, open_fh(READ, 0)])),
            after(1, restarted(call(0, 0, 2, &[PF1, open_fh(READ, 0)]))),
        ],
        &[
            Witness::Resumed,
            Witness::ResumeRevoked,
            Witness::OpenFailed,
            Witness::Opened,
        ],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, WRITE, 0)]),
        call(0, 0, 2, &[remove(A)]),
    ];
    s.recovery = Some(&[]);
    s.stops = 1;
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // A client holds a write lock, and the disk may fail the reopen of its
    // file at the resume. Another wants the same lock, and the server is
    // killed after that: the holder reclaims, and never do two hold it.
    // `mut_resume_unopened_revoked`.
    let relock = Op::Lock {
        locker: Locker::New {
            open: StateId::CURRENT,
            owner: owner(),
        },
        offset: 0,
        length: 4,
        write: true,
        reclaim: true,
        held: false,
    };
    let reclaim = [PF0, reclaim_open(BOTH, 0), relock, Op::ReclaimComplete];
    let mut s = base(
        "resume-unreadable",
        2,
        vec![
            restarted(call(
                1,
                0,
                1,
                &[
                    Op::ReclaimComplete,
                    PF0,
                    open_fh(BOTH, 0),
                    lock(StateId::CURRENT, 0, 4),
                ],
            )),
            restarted(call(0, 0, 1, &reclaim)),
            Spec {
                epoch: 2,
                ..call(0, 0, 1, &reclaim)
            },
        ],
        &[Witness::Resumed, Witness::ResumeRefused, Crashed, Reclaimed],
    );
    s.setup = vec![call(
        0,
        0,
        1,
        &[
            Op::ReclaimComplete,
            open(A, BOTH, 0),
            lock(StateId::CURRENT, 0, 4),
        ],
    )];
    s.complete = false;
    s.recovery = Some(&[]);
    s.stops = 1;
    s.errors = 0;
    all.push(s);

    // A sleeper stays one across the restart, and is ended by a conflict
    // after it as before it.
    let mut s = base(
        "resume-courtesy",
        2,
        vec![
            restarted(call(1, 0, 1, &[open(A, WRITE, 0)])),
            after(1, restarted(call(0, 0, 1, &[PF0, write_as(held(1))]))),
        ],
        &[Witness::Resumed, Witness::Courtesy, Revoked],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, WRITE, WRITE)])];
    s.recovery = Some(&[]);
    s.ticks = &[10];
    s.stops = 1;
    s.errors = 1;
    all.push(s);

    all
}
