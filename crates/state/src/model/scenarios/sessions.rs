//! COMPOUNDs, retries and sessions.

use super::*;
use Witness::{
    ClientGone, Committed, Created, DestroyDelayed, Destroyed, FalseRetry, Fenced, NotBound,
    Removed, Renamed, Replayed, RetryDelayed, TableFull, Uncached,
};

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // Several operations each, resumed step by step.
    all.push(base(
        "compound",
        2,
        vec![
            call(
                0,
                0,
                1,
                &[
                    create_truncate(NEW, 2, 0),
                    write(),
                    Op::Commit,
                    close(StateId::CURRENT),
                ],
            ),
            call(1, 0, 1, &[remove(NEW), create(NEW)]),
        ],
        &[Committed, Removed, Fenced],
    ));

    // Two COMPOUNDs that take the same directories in opposite order.
    all.push(base(
        "compound-cross",
        2,
        vec![
            call(0, 0, 1, &[create(NEW), create((D1, 0))]),
            call(1, 0, 1, &[create((D1, 0)), create(NEW)]),
        ],
        &[Fenced],
    ));

    // Retries on a second connection, of a running or parked or finished
    // request, and retries that are not the original.
    let mut uncached = call(1, 0, 1, &[remove(B)]);
    uncached.cache = false;
    let mut s = base(
        "retry",
        2,
        vec![call(0, 0, 1, &[rename(A, B), remove(B)]), uncached],
        &[RetryDelayed, Replayed, Uncached, FalseRetry, Renamed],
    );
    s.retries = 2;
    s.false_retries = 1;
    all.push(s);

    // DESTROY_SESSION racing its session's requests: from a bare request, as
    // the last operation of one of its own, and from an unbound connection.
    let destroy = destroy_session(0);
    let mut s = base(
        "destroy-session",
        2,
        vec![
            call(0, 0, 2, &[PF0, write_as(held(1))]),
            bare(0, destroy.clone()),
            call(1, 0, 1, core::slice::from_ref(&destroy)),
            call(0, 1, 1, &[remove(B), destroy]),
        ],
        &[Destroyed, DestroyDelayed, NotBound],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, 2, 0)])];
    s.retries = 1;
    all.push(s);

    // A new client: confirmation is a disk write that can fail, be retried and
    // race DESTROY_CLIENTID.
    let fresh = ClientId(110);
    let mut s = base(
        "create-session",
        1,
        vec![
            bare(1, exchange(1, 1)),
            after(1, bare(1, create_session(fresh))),
            after(1, bare(1, Op::DestroyClientId { client: fresh })),
        ],
        &[Created, ClientGone, Fenced],
    );
    s.retries = 2;
    all.push(s);

    // A full session table refuses before the record is written.
    let mut s = base(
        "sessions-full",
        1,
        vec![
            bare(1, exchange(1, 1)),
            after(1, bare(1, create_session(ClientId(110)))),
        ],
        &[TableFull],
    );
    s.limits.sessions = limit(1, 1);
    all.push(s);

    all
}
