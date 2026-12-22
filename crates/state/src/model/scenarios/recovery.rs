//! Restart: the grace period, reclaim and RECLAIM_COMPLETE.

use super::*;
use Witness::{Crashed, Expired, GraceOver, InGrace, Locked, NoGrace, Opened, Reclaimed, Revoked};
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

    // A conflicting OPEN takes a lapsed client's state, then the server
    // restarts at any point: the loser may not reclaim.
    let mut s = base(
        "forfeit-restart",
        2,
        vec![
            call(1, 0, 1, &[open(A, WRITE, 0)]),
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            restarted(call(0, 0, 1, &[PF0, reclaim_open(WRITE, WRITE)])),
            // Back before it has freed what it lost: new state does not make
            // it eligible again.
            call(0, 2, 2, &[open(B, READ, 0)]),
        ],
        &[Revoked, Expired, Crashed],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, WRITE, WRITE)])];
    s.recovery = Some(&[]);
    s.ticks = &[10];
    s.errors = 1;
    all.push(s);

    all
}
