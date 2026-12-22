//! What the server needs of State beyond the protocol core: each with the
//! fault that takes it away.

use super::*;
use Witness::{
    CallbackRefused, CallbackRenewed, Committed, Created, GraceOver, InGrace, LookRefused, Reaped,
    RefusedRan, Removed, Renamed, SlotRetired, Written,
};
use glidenfs_kernels::grace::Kind;

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // CB_RECALL_SLOT: slot 1 is above the window. `mut_window_ignored`.
    let mut s = base(
        "slot-window",
        1,
        vec![
            call(0, 0, 1, &[PF0, write()]),
            call(0, 1, 1, &[PF0, write()]),
        ],
        &[SlotRetired, Written],
    );
    s.window = 0;
    s.retries = 1;
    all.push(s);

    // A reply that cannot fit: refused before its sequence ID is spent, so
    // the same ID runs when sent again. `mut_refusal_spends_serial`.
    let mut s = base(
        "reply-refused",
        1,
        vec![too_big(call(0, 0, 1, &[PF0, write()]))],
        &[RefusedRan],
    );
    s.retries = 2;
    all.push(s);

    // A refused callback offer is CREATE_SESSION's cached result: the same
    // csa_sequence gets it again, whatever it now offers.
    // `mut_callback_refusal_uncached`.
    let offer = |bad_callback| Op::CreateSession {
        client: ClientId(110),
        serial: 1,
        slots: 2,
        backchannel: false,
        bad_callback,
    };
    all.push(base(
        "offer-refused",
        1,
        vec![
            bare(1, exchange(1, 1)),
            after(1, bare(1, offer(true))),
            after(2, bare(1, offer(false))),
        ],
        &[CallbackRefused],
    ));

    // Disk records carry the client's own owner and verifier, here while a
    // reboot replaces one incarnation by the next; every scenario with expiry
    // checks the other writes. `mut_record_misnamed`.
    let mut s = base(
        "records-named",
        1,
        vec![
            bare(0, exchange(0, 2)),
            after(1, bare(0, create_session(ClientId(111)))),
        ],
        &[Created],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, WRITE, 0)])];
    all.push(s);

    // Grace: nothing a reclaim could forbid succeeds. `mut_grace_open_only`.
    let mut s = base(
        "grace-io",
        1,
        vec![
            call(0, 0, 1, &[PF0, write()]),
            call(0, 1, 1, &[remove(B)]),
            call(0, 0, 2, &[rename(A, NEW)]),
            call(0, 1, 2, &[PF0, set_size(StateId::ANONYMOUS)]),
        ],
        &[InGrace, GraceOver, Written, Removed, Renamed],
    );
    s.recovery = Some(&[(1, Kind::Eligible)]);
    s.ticks = &[10];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // A callback reply renews a live lease only. `mut_callback_revives`.
    let mut s = base(
        "callback-lease",
        1,
        vec![call(0, 0, 2, &[PF0, write_as(held(1))])],
        &[CallbackRenewed],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, WRITE, 0)])];
    s.ticks = &[5, 10];
    s.callbacks = 2;
    all.push(s);

    // Two opens of an unlinked file: its handle goes when the second ends, by
    // CLOSE or by expiry. `mut_reap_open`.
    let mut s = base(
        "last-open",
        3,
        vec![
            call(0, 0, 2, &[PF0, close(held(1))]),
            call(1, 0, 2, &[PF0, write_as(held(2)), close(held(2))]),
            call(2, 0, 1, &[remove(A)]),
        ],
        &[Reaped, Removed],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(1, 0, 1, &[open(A, WRITE, 0)]),
    ];
    s.ticks = &[10];
    all.push(s);

    // GUARDED create of a file held against it by a lapsed client: EXIST, and
    // nothing is taken. `mut_refused_lookup_lost`.
    let mut s = base(
        "guarded-create",
        2,
        vec![call(
            1,
            0,
            1,
            &[Op::Open {
                dir: A.0,
                name: A.1,
                owner: owner(),
                share: Share {
                    access: WRITE,
                    deny: 0,
                },
                how: How::Guarded,
                truncate: false,
            }],
        )],
        &[LookRefused],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, READ, WRITE)])];
    s.ticks = &[10];
    all.push(s);

    // One witness for the export: a write to a second file is made stable.
    let mut s = base(
        "flush-table",
        1,
        vec![
            call(0, 0, 1, &[PF0, write(), Op::Commit]),
            after(1, call(0, 1, 1, &[PF1, write(), Op::Commit])),
        ],
        &[Written, Committed],
    );
    s.limits.witnesses = 1;
    s.errors = 0;
    all.push(s);

    // A server that makes its own writes durable leaves no entry behind.
    let mut s = base(
        "flush-table-stable",
        1,
        vec![
            call(0, 0, 1, &[PF0, write_sync(StateId::ANONYMOUS)]),
            after(1, call(0, 1, 1, &[PF1, write_sync(StateId::ANONYMOUS)])),
        ],
        &[Written],
    );
    s.limits.witnesses = 1;
    s.errors = 0;
    all.push(s);

    all
}
