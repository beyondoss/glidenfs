//! A restart's NAMES round, as the log's row says it: who is to send, and
//! that a forgiven wait for a slot does not count against a recalled grant.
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

/// `after` is `before` but for what `owner`'s row says of its names.
pub open spec fn row_only(before: Server, after: Server, owner: OwnerId) -> bool {
    &&& after == (Server { logs: after.logs, ..before })
    &&& after.logs@.len() == before.logs@.len()
    &&& forall|k: int|
        0 <= k < before.logs@.len() ==> #[trigger] after.logs@[k] == (Log {
            names: after.logs@[k].names,
            ..before.logs@[k]
        }) && (before.logs@[k].owner != owner ==> after.logs@[k] == before.logs@[k])
}

/// Set what the row of `owner` says of its names.
fn mark(s: Server, owner: OwnerId, names: Names) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        row_only(s, result, owner),
        forall|k: int|
            0 <= k < result.logs@.len() && (#[trigger] result.logs@[k]).owner == owner
                ==> result.logs@[k].names == names,
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.logs@, o),
{
    let Some(i) = find_log(&s.logs, owner) else {
        return s;
    };
    let log = s.logs[i];
    assert(super::sound(s.logs@[i as int]));
    assert(log.started.0 > log.applied.0 ==> super::has_owner(s.grants@, log.owner));
    let next = Log { names, ..log };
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
    mark(s, owner, Names::Given)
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
    mark(s, owner, Names::Wanted)
}

/// What [`super::Event::Queued`] does: every wait for one of the owner's grants
/// starts anew, so that none is overdue a lease from `now`.
pub open spec fn queued_as(before: Server, after: Server, owner: OwnerId, now: Millis) -> bool {
    &&& after == (Server { stalls: after.stalls, ..before })
    &&& after.stalls@.len() == before.stalls@.len()
    &&& forall|k: int|
        0 <= k < before.stalls@.len() ==> #[trigger] after.stalls@[k] == (if holds(
            before.grants@,
            before.stalls@[k].number,
            owner,
        ) {
            Stall { since: now, moved: now, ..before.stalls@[k] }
        } else {
            before.stalls@[k]
        })
}

/// The owner waits for a slot, behind other sandboxes or an owner of its own,
/// and the clock of a recalled grant does not run against it. That this ends,
/// however long it waits and whatever other owners do, is the caller's:
/// [`crate::turns::Turns::forgive`] says yes for
/// [`crate::turns::FORGIVEN_LEASES`] from an owner's first wait and never
/// after.
pub(super) fn queued(s: Server, owner: OwnerId, now: Millis) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        queued_as(s, result, owner, now),
{
    restarted_waits(s, owner, now)
}

} // verus!
