//! Leases, courtesy, reboot and the client table.

use super::*;
use Witness::{Courtesy, Lapsed, Removed, ReplaceDelayed, Replaced, Revoked, Shed, TableFull};

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // Expiry during requests. Client 0 holds two files against writing, two
    // others want one each, and client 0 comes back.
    let mut s = base(
        "expiry",
        3,
        vec![
            call(1, 0, 1, &[open(A, 2, 0)]),
            call(2, 0, 1, &[remove(B)]),
            call(0, 0, 3, &[PF1, close(held(2))]),
            call(0, 1, 1, &[PF0, write_as(held(1))]),
        ],
        &[Revoked, Removed, Courtesy, Lapsed],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, 3, 2)]),
        call(0, 0, 2, &[open(B, 1, 2)]),
    ];
    s.ticks = &[10];
    s.retries = 1;
    all.push(s);

    // A courtesy pool of one, and a hold that runs out.
    let mut s = base(
        "courtesy-pool",
        2,
        vec![
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            call(1, 1, 1, &[PF0, close(held(2))]),
        ],
        &[Courtesy],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, 2, 0)]),
        call(1, 0, 1, &[open(A, 2, 0)]),
    ];
    s.limits.courtesy = 1;
    s.ticks = &[10, 86_400];
    all.push(s);

    // A client reboots: CREATE_SESSION for its new incarnation replaces the
    // old one and its opens, but not under a running request.
    let mut s = base(
        "reboot",
        1,
        vec![
            call(0, 1, 1, &[PF0, write_as(held(1))]),
            bare(0, exchange(0, 2)),
            after(2, bare(0, create_session(ClientId(112)))),
        ],
        &[Replaced, ReplaceDelayed],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, 2, 0)])];
    s.retries = 1;
    all.push(s);

    // One principal churns client records beside another's idle one (audit
    // F5): it sheds only its own, and only idle ones.
    let mut s = base(
        "client-churn",
        1,
        vec![
            bare(1, exchange(1, 1)),
            after(1, bare(1, create_session(ClientId(110)))),
            after(
                2,
                bare(
                    1,
                    Op::DestroySession {
                        session: SessionId(111),
                    },
                ),
            ),
            bare(1, exchange(2, 1)),
            after(8, bare(1, exchange(3, 1))),
            after(8, bare(1, exchange(4, 1))),
        ],
        &[Shed],
    );
    s.limits.clients = limit(4, 2);
    s.crashes = 0;
    all.push(s);

    // A principal whose records are all in use is refused.
    let mut s = base(
        "clients-in-use",
        1,
        vec![bare(0, exchange(5, 1))],
        &[TableFull],
    );
    s.limits.clients = limit(4, 1);
    all.push(s);

    all
}
