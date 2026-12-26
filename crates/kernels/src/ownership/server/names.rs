//! A restart's NAMES round, as the log's row says it: who is to send, and how
//! the wait for a slot counts against a recalled grant.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::end::same_running;
use super::list::find_log;
use super::log::put;
use super::overdue::restarted_waits;
#[cfg(verus_keep_ghost)]
use super::overdue::{Stall, holds};
use super::{Log, Names, Server};
#[cfg(verus_keep_ghost)]
use super::{inv, running};
use crate::ownership::{Millis, OwnerId};

verus! {

/// `after` is `before` but for what `owner`'s row says of its names and slot.
pub open spec fn row_only(before: Server, after: Server, owner: OwnerId) -> bool {
    &&& after == (Server { logs: after.logs, ..before })
    &&& after.logs@.len() == before.logs@.len()
    &&& forall|k: int|
        0 <= k < before.logs@.len() ==> #[trigger] after.logs@[k] == (Log {
            names: after.logs@[k].names,
            seated: after.logs@[k].seated,
            ..before.logs@[k]
        }) && (before.logs@[k].owner != owner ==> after.logs@[k] == before.logs@[k])
}

/// Set what the row of `owner` says of its names and slot.
fn mark(s: Server, owner: OwnerId, names: Option<Names>, seated: bool) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        row_only(s, result, owner),
        forall|k: int|
            0 <= k < result.logs@.len() && (#[trigger] result.logs@[k]).owner == owner
                ==> result.logs@[k].names == (match names {
                Some(n) => n,
                None => s.logs@[k].names,
            }) && result.logs@[k].seated == (s.logs@[k].seated || seated),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.logs@, o),
{
    let Some(i) = find_log(&s.logs, owner) else {
        return s;
    };
    let log = s.logs[i];
    assert(super::sound(s.logs@[i as int]));
    assert(log.started.0 > log.applied.0 ==> super::has_owner(s.grants@, log.owner));
    let next = Log {
        names: match names {
            Some(n) => n,
            None => log.names,
        },
        seated: log.seated || seated,
        ..log
    };
    let ghost before = s;
    let s = put(s, i, next);
    proof {
        same_running(before.logs@, s.logs@, i as int);
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies k == i by {
            if k < i {
                assert(before.logs@[k].owner != before.logs@[i as int].owner);
            } else if k > i {
                assert(before.logs@[i as int].owner != before.logs@[k].owner);
            }
        }
    }
    s
}

/// The names are looked up.
pub(super) fn named(s: Server, owner: OwnerId) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        row_only(s, result, owner),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.logs@, o),
{
    mark(s, owner, Some(Names::Given), false)
}

/// What was made of the names is gone: they are wanted again.
pub(super) fn dropped(s: Server, owner: OwnerId) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        row_only(s, result, owner),
        forall|k: int|
            0 <= k < result.logs@.len() && (#[trigger] result.logs@[k]).owner == owner
                ==> result.logs@[k].names is Wanted,
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.logs@, o),
{
    mark(s, owner, Some(Names::Wanted), false)
}

/// The owner has a slot: it has had its turn.
pub(super) fn claimed(s: Server, owner: OwnerId) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        row_only(s, result, owner),
        forall|k: int|
            0 <= k < result.logs@.len() && (#[trigger] result.logs@[k]).owner == owner
                ==> result.logs@[k].seated,
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.logs@, o),
{
    mark(s, owner, None, true)
}

/// What [`super::Event::Queued`] does: an owner that has had no slot since
/// the restart has every wait for one of its grants start anew, so that none
/// is overdue a lease from `now`, and one that has had its turn gets nothing.
pub open spec fn queued_as(before: Server, after: Server, owner: OwnerId, now: Millis) -> bool {
    &&& after == (Server { stalls: after.stalls, ..before })
    &&& after.stalls@.len() == before.stalls@.len()
    &&& forall|k: int|
        0 <= k < before.stalls@.len() ==> #[trigger] after.stalls@[k] == (if unseated(
            before.logs@,
            owner,
        ) && holds(before.grants@, before.stalls@[k].number, owner) {
            Stall { since: now, moved: now, ..before.stalls@[k] }
        } else {
            before.stalls@[k]
        })
}

pub open spec fn unseated(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int| 0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && !logs[i].seated
}

/// The owner waits in line for its first slot: the clock of a recalled grant
/// does not run against it. The line moves ([`crate::turns::liveness`]) and no
/// slot is held for ever ([`crate::turns::HOLD_LEASES`]), so it has a slot in
/// the end, and after that no wait is forgiven.
pub(super) fn queued(s: Server, owner: OwnerId, now: Millis) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        queued_as(s, result, owner, now),
{
    let Some(i) = find_log(&s.logs, owner) else {
        assert(!unseated(s.logs@, owner));
        return s;
    };
    assert(unseated(s.logs@, owner) == !s.logs@[i as int].seated) by {
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies k == i by {
            if k < i {
                assert(s.logs@[k].owner != s.logs@[i as int].owner);
            } else if k > i {
                assert(s.logs@[i as int].owner != s.logs@[k].owner);
            }
        }
    }
    if s.logs[i].seated {
        return s;
    }
    restarted_waits(s, owner, now)
}

} // verus!
