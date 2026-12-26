//! A recalled grant whose owner gets nowhere. An owner is overdue once
//! somebody waits for the grant and it has made no progress towards giving it
//! back for a lease, or has had [`OVERDUE_LEASES`] of them whatever it did: a
//! log of 20,000 changes sent one a lease would hold the folder for weeks.
//!
//! An overdue owner lives and may still answer alone, so it is not ended at
//! once: GRANT and RENEW, the answers that move its own clock, are refused,
//! and a lease later it is ended as a lapsed one is. There is no way back. So
//! whoever keeps asking goes on within two leases of an owner that gets
//! nowhere, and within [`OVERDUE_LEASES`] and one of any.
//!
//! Progress is a change of the owner's log that ran, or a page of ADOPT that
//! handed over something new. The time is the server's and is not saved.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::Grant;
use super::list::find_grant_owner;
use super::{Log, MAX_GRANTS, Server};
use crate::ownership::{GrantId, Millis, OwnerId};

verus! {

/// The leases a recalled grant is waited for at the most.
pub const OVERDUE_LEASES: u64 = 5;

/// How long one recalled grant has been waited for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Stall {
    pub number: GrantId,
    /// Since when somebody has waited for it, without a break of a lease.
    pub since: Millis,
    /// When its owner last got nearer to giving it back.
    pub moved: Millis,
    /// When somebody was last told to wait for it.
    pub asked: Millis,
}

pub open spec fn ago(then: Millis, now: Millis) -> int {
    if now.0 >= then.0 {
        now.0 - then.0
    } else {
        0
    }
}

/// Somebody still waits, and the owner has had its time.
pub open spec fn overdue(stall: Stall, now: Millis, lease: Millis) -> bool {
    ago(stall.asked, now) < lease.0 && (ago(stall.moved, now) >= lease.0 || ago(stall.since, now)
        >= OVERDUE_LEASES * lease.0)
}

/// Grant `number` is `owner`'s.
pub open spec fn holds(grants: Seq<Grant>, number: GrantId, owner: OwnerId) -> bool {
    exists|i: int|
        0 <= i < grants.len() && (#[trigger] grants[i]).owner == owner && grants[i].number
            == number
}

/// `grant` of the table has been waited for too long.
pub open spec fn grant_overdue(s: Server, grant: Grant, now: Millis) -> bool {
    exists|k: int|
        0 <= k < s.stalls@.len() && (#[trigger] s.stalls@[k]).number == grant.number && overdue(
            s.stalls@[k],
            now,
            s.lease,
        )
}

/// One of `owner`'s grants has been waited for too long.
pub open spec fn late(s: Server, owner: OwnerId, now: Millis) -> bool {
    exists|g: int|
        0 <= g < s.grants@.len() && (#[trigger] s.grants@[g]).owner == owner && grant_overdue(
            s,
            s.grants@[g],
            now,
        )
}

fn is_overdue_stall(stall: Stall, now: Millis, lease: Millis) -> (result: bool)
    ensures
        result == overdue(stall, now, lease),
{
    let asked = now.0.saturating_sub(stall.asked.0);
    let moved = now.0.saturating_sub(stall.moved.0);
    let since = now.0.saturating_sub(stall.since.0);
    asked < lease.0 && (moved >= lease.0 || since / OVERDUE_LEASES >= lease.0)
}

/// Whether the row has been overdue for a lease.
pub(super) fn is_over(log: Log, now: Millis, lease: Millis) -> (result: bool)
    ensures
        result == super::row_over(log, now, lease),
{
    match log.fenced {
        Some(since) => now.0.saturating_sub(since.0) >= lease.0,
        None => false,
    }
}

/// Whether grant `number` has been waited for too long.
pub(super) fn is_overdue(s: &Server, number: GrantId, now: Millis) -> (result: bool)
    ensures
        result == exists|k: int|
            0 <= k < s.stalls@.len() && (#[trigger] s.stalls@[k]).number == number && overdue(
                s.stalls@[k],
                now,
                s.lease,
            ),
{
    let mut i: usize = 0;
    while i < s.stalls.len()
        invariant
            i <= s.stalls@.len(),
            forall|k: int|
                0 <= k < i ==> !((#[trigger] s.stalls@[k]).number == number && overdue(
                    s.stalls@[k],
                    now,
                    s.lease,
                )),
        decreases s.stalls@.len() - i,
    {
        if s.stalls[i].number.0 == number.0 && is_overdue_stall(s.stalls[i], now, s.lease) {
            return true;
        }
        i += 1;
    }
    false
}

/// Somebody was told to wait for grant `number`. One who had stopped asking
/// for a lease starts the time again.
#[verifier::loop_isolation(false)]
pub(super) fn waited(s: Server, number: GrantId, now: Millis) -> (result: Server)
    requires
        super::inv(s),
        super::numbers(s.grants@, number),
    ensures
        super::inv(result),
        result == (Server { stalls: result.stalls, ..s }),
{
    // Grace is for the owners to come back in.
    if s.grace {
        return s;
    }
    let ghost start = s;
    let mut s = s;
    let fresh = Stall { number, since: now, moved: now, asked: now };
    let mut i: usize = 0;
    while i < s.stalls.len()
        invariant
            i <= s.stalls@.len(),
            s == start,
        decreases s.stalls@.len() - i,
    {
        let stall = s.stalls[i];
        if stall.number.0 == number.0 {
            let next = if now.0.saturating_sub(stall.asked.0) < s.lease.0 {
                Stall { asked: now, ..stall }
            } else {
                fresh
            };
            assert(next.number == start.stalls@[i as int].number);
            s.stalls.set(i, next);
            assert forall|k: int| 0 <= k < s.stalls@.len() implies super::numbers(
                s.grants@,
                #[trigger] s.stalls@[k].number,
            ) by {
                assert(super::numbers(start.grants@, start.stalls@[k].number));
                assert(s.stalls@[k].number == start.stalls@[k].number);
            }
            return s;
        }
        i += 1;
    }
    if s.stalls.len() < MAX_GRANTS {
        s.stalls.push(fresh);
        assert forall|k: int| 0 <= k < s.stalls@.len() implies super::numbers(
            s.grants@,
            #[trigger] s.stalls@[k].number,
        ) by {
            if k < start.stalls@.len() {
                assert(s.stalls@[k] == start.stalls@[k]);
            }
        }
    }
    s
}

/// `owner` got nearer to giving back what it holds.
pub(super) fn moved_on(s: Server, owner: OwnerId, now: Millis) -> (result: Server)
    requires
        super::inv(s),
    ensures
        super::inv(result),
        result == (Server { stalls: result.stalls, ..s }),
        result.stalls@.len() == s.stalls@.len(),
        // Every wait for one of its grants starts its lease again, and no
        // other does.
        forall|k: int|
            0 <= k < s.stalls@.len() ==> #[trigger] result.stalls@[k] == (if holds(
                s.grants@,
                s.stalls@[k].number,
                owner,
            ) {
                Stall { moved: now, ..s.stalls@[k] }
            } else {
                s.stalls@[k]
            }),
{
    let ghost start = s;
    let mut s = s;
    let mut i: usize = 0;
    while i < s.stalls.len()
        invariant
            i <= s.stalls@.len(),
            s == (Server { stalls: s.stalls, ..start }),
            forall|k: int| i <= k < s.stalls@.len() ==> #[trigger] s.stalls@[k] == start.stalls@[k],
            forall|k: int|
                0 <= k < i ==> #[trigger] s.stalls@[k] == (if holds(
                    start.grants@,
                    start.stalls@[k].number,
                    owner,
                ) {
                    Stall { moved: now, ..start.stalls@[k] }
                } else {
                    start.stalls@[k]
                }),
            s.stalls@.len() == start.stalls@.len(),
            forall|k: int|
                0 <= k < s.stalls@.len() ==> (#[trigger] s.stalls@[k]).number == start.stalls@[k].number,
        decreases s.stalls@.len() - i,
    {
        let stall = s.stalls[i];
        if find_grant_owner(&s.grants, stall.number, owner) {
            s.stalls.set(i, Stall { moved: now, ..stall });
        }
        i += 1;
    }
    assert forall|k: int| 0 <= k < s.stalls@.len() implies super::numbers(
        s.grants@,
        #[trigger] s.stalls@[k].number,
    ) by {
        assert(s.stalls@[k].number == start.stalls@[k].number);
        assert(super::numbers(start.grants@, start.stalls@[k].number));
    }
    s
}

/// Every wait for one of `owner`'s grants starts anew: see
/// [`super::Event::Queued`].
#[verifier::loop_isolation(false)]
pub(super) fn restarted_waits(s: Server, owner: OwnerId, now: Millis) -> (result: Server)
    requires
        super::inv(s),
    ensures
        super::inv(result),
        result == (Server { stalls: result.stalls, ..s }),
        result.stalls@.len() == s.stalls@.len(),
        forall|k: int|
            0 <= k < s.stalls@.len() ==> #[trigger] result.stalls@[k] == (if holds(
                s.grants@,
                s.stalls@[k].number,
                owner,
            ) {
                Stall { since: now, moved: now, ..s.stalls@[k] }
            } else {
                s.stalls@[k]
            }),
{
    let ghost start = s;
    let mut s = s;
    let mut i: usize = 0;
    while i < s.stalls.len()
        invariant
            i <= s.stalls@.len(),
            s == (Server { stalls: s.stalls, ..start }),
            forall|k: int| i <= k < s.stalls@.len() ==> #[trigger] s.stalls@[k] == start.stalls@[k],
            forall|k: int|
                0 <= k < i ==> #[trigger] s.stalls@[k] == (if holds(
                    start.grants@,
                    start.stalls@[k].number,
                    owner,
                ) {
                    Stall { since: now, moved: now, ..start.stalls@[k] }
                } else {
                    start.stalls@[k]
                }),
            s.stalls@.len() == start.stalls@.len(),
            forall|k: int|
                0 <= k < s.stalls@.len() ==> (#[trigger] s.stalls@[k]).number == start.stalls@[k].number,
        decreases s.stalls@.len() - i,
    {
        let stall = s.stalls[i];
        if find_grant_owner(&s.grants, stall.number, owner) {
            s.stalls.set(i, Stall { since: now, moved: now, ..stall });
        }
        i += 1;
    }
    assert forall|k: int| 0 <= k < s.stalls@.len() implies super::numbers(
        s.grants@,
        #[trigger] s.stalls@[k].number,
    ) by {
        assert(s.stalls@[k].number == start.stalls@[k].number);
        assert(super::numbers(start.grants@, start.stalls@[k].number));
    }
    s
}

/// The liveness partner: a stall somebody still waits on is overdue once
/// [`OVERDUE_LEASES`] have passed, whatever its owner did meanwhile.
pub proof fn waited_long_enough(stall: Stall, now: Millis, lease: Millis)
    requires
        ago(stall.asked, now) < lease.0,
        ago(stall.since, now) >= OVERDUE_LEASES * lease.0,
    ensures
        overdue(stall, now, lease),
{
}

}
