//! Bugs found in the server on 12-21, each as the interleaving that showed
//! it. The fault named with each puts it back.

use super::*;
use Witness::{
    CallbackDown, ClientGone, Courtesy, Destroyed, Expired, Freed, IoDenied, NewClient, Opened,
    Revoked, Shed, Tested,
};

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // Audit PF1 (4804bc3): a size SETATTR with the anonymous stateid against an
    // OPEN by handle of the same file, with a courtesy client and recovery.
    // `mut_two_lock_orders` deadlocks them.
    let mut s = base(
        "bug-setattr-open",
        3,
        vec![
            call(1, 0, 1, &[PF0, set_size(StateId::ANONYMOUS)]),
            call(2, 0, 1, &[PF0, open_fh(READ, 0)]),
        ],
        &[Opened],
    );
    s.setup = vec![call(0, 0, 1, &[open(B, READ, 0)])];
    s.ticks = &[10];
    s.recovery = Some(&[]);
    s.errors = 1;
    all.push(s);

    // 18e538e: the returning client's CLOSE, WRITE and FREE_STATEID race the
    // request that revokes its state. It must be told EXPIRED, never
    // BAD_STATEID. `mut_revoke_forgets`.
    let mut s = base(
        "bug-own-revocation",
        2,
        vec![
            call(1, 0, 1, &[open(A, WRITE, 0)]),
            call(0, 0, 3, &[PF0, close(held(1))]),
            call(0, 1, 1, &[PF0, write_as(held(1)), Op::Commit]),
            after(1, call(0, 1, 2, &[test_stateids(&[held(1), held(2)])])),
            after(8, call(0, 0, 4, &[free(held(2)), free(held(1))])),
        ],
        &[Revoked, Expired, Courtesy, Freed, Tested],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, WRITE, WRITE)]),
        call(0, 0, 2, &[PF0, lock(held(1), 0, 4)]),
    ];
    s.ticks = &[10];
    s.recovery = Some(&[]);
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // A client destroys its session and itself as soon as each reply arrives.
    // It must not be told DELAY or BUSY. `mut_answer_before_release`.
    let mut s = base(
        "bug-destroy-after-reply",
        1,
        vec![
            call(0, 0, 2, &[PF0, write_as(held(1)), close(held(1))]),
            after(1, call(0, 1, 1, &[destroy_session(0)])),
            after(
                2,
                bare(
                    0,
                    Op::DestroyClientId {
                        client: ClientId(100),
                    },
                ),
            ),
        ],
        &[Destroyed, ClientGone],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, BOTH, 0)])];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // The client table full of dead clients, of other principals, refuses a
    // new one. `mut_dead_stay`.
    let mut s = base(
        "bug-dead-clients",
        2,
        vec![bare(2, exchange(2, 1))],
        &[Shed, NewClient],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(1, 0, 1, &[open(B, READ, 0)]),
    ];
    s.limits.clients = limit(2, 2);
    s.ticks = &[10];
    s.recovery = Some(&[]);
    s.errors = 1;
    all.push(s);

    // The same for the stateid table: dead clients' opens make room.
    let mut s = base(
        "bug-dead-opens",
        2,
        vec![call(1, 0, 2, &[open(B, READ, 0)])],
        &[Opened],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(1, 0, 1, &[open(A, READ, 0)]),
    ];
    s.limits.states = limit(2, 2);
    s.ticks = &[10];
    s.errors = 1;
    all.push(s);

    // Anonymous I/O meets a deny mode held by a lapsed client, and one by a
    // live client.
    let mut s = base(
        "anonymous-courtesy",
        3,
        vec![
            call(2, 0, 1, &[PF0, write()]),
            call(2, 1, 1, &[PF1, write()]),
        ],
        &[Revoked, IoDenied],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, WRITE)]),
        call(1, 0, 1, &[open(B, READ, WRITE)]),
    ];
    s.ticks = &[10];
    s.recovery = Some(&[]);
    s.errors = 1;
    all.push(s);

    // The backchannel: its probe and the connection closing are events, and
    // SEQUENCE reports the path.
    let mut s = base(
        "callbacks",
        1,
        vec![
            call(0, 0, 1, &[PF0, write()]),
            call(0, 1, 1, &[PF0, write()]),
            bare(
                0,
                Op::BindConn {
                    session: session_id(0),
                    backchannel: true,
                },
            ),
        ],
        &[CallbackDown],
    );
    s.backchannel = true;
    s.closes = 1;
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    all
}
