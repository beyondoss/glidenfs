//! Where grants are dropped, and an owner's end.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::access::recall_all;
#[cfg(verus_keep_ghost)]
use super::failed;
#[cfg(verus_keep_ghost)]
use super::list::removal;
use super::list::{find_log, forget, woken, woken_sleepers};
use super::log::put;
use super::tidy::{owns, settle};
#[cfg(verus_keep_ghost)]
use super::{
    Event, disjoint, ending, explained, folders, has_owner, inv, kept, numbered, positions,
    restarted, rival, running, sound, told, unique,
};
use super::{Grant, Log, Out, Reply, Server};
#[cfg(verus_keep_ghost)]
use crate::ownership::overlapping;
use crate::ownership::room::saved;
use crate::ownership::{Boot, GrantId, OwnerId, Position, Principal, overlaps};

verus! {

/// Which of an owner's grants.
#[derive(Clone, Copy)]
pub(super) enum Which {
    All,
    One(GrantId),
}

pub(super) open spec fn selects(grant: Grant, owner: OwnerId, which: Which) -> bool {
    grant.owner == owner && match which {
        Which::All => true,
        Which::One(number) => grant.number == number,
    }
}

fn is_selected(grant: &Grant, owner: OwnerId, which: Which) -> (result: bool)
    ensures
        result == selects(*grant, owner, which),
{
    grant.owner.0 == owner.0 && match which {
        Which::All => true,
        Which::One(number) => grant.number.0 == number.0,
    }
}

/// `left` is `all` partway through taking the selected grants out: nothing else
/// has left, and whoever waited on what did is in `proceed`.
spec fn taking(
    start: Server,
    left: Seq<Grant>,
    already: Seq<OwnerId>,
    proceed: Seq<OwnerId>,
    owner: OwnerId,
    which: Which,
) -> bool {
    let all = start.grants@;
    &&& disjoint(left)
    &&& kept(left, all)
    &&& left.len() <= all.len()
    &&& folders(left) <= folders(all)
    &&& forall|j: int|
        0 <= j < all.len() && !selects(#[trigger] all[j], owner, which) ==> left.contains(all[j])
    &&& (exists|j: int|
        0 <= j < all.len() && selects(#[trigger] all[j], owner, which) && !left.contains(all[j]))
        ==> left.len() < all.len()
    &&& forall|o: OwnerId| already.contains(o) ==> #[trigger] proceed.contains(o)
    &&& told(start, left, proceed)
}

/// Taking one more selected grant out, and telling who waited, keeps [`taking`].
proof fn one_gone(
    start: Server,
    rest: Seq<Grant>,
    already: Seq<OwnerId>,
    noted: Seq<OwnerId>,
    proceed: Seq<OwnerId>,
    owner: OwnerId,
    which: Which,
    i: int,
)
    requires
        taking(start, rest, already, noted, owner, which),
        0 <= i < rest.len(),
        selects(rest[i], owner, which),
        forall|k: int| 0 <= k < i ==> !selects(#[trigger] rest[k], owner, which),
        forall|o: OwnerId| noted.contains(o) ==> #[trigger] proceed.contains(o),
        forall|w: int|
            0 <= w < start.waiters@.len() && (#[trigger] start.waiters@[w]).who != rest[i].owner
                && overlapping(start.waiters@[w].node@, rest[i].node@) ==> proceed.contains(
                start.waiters@[w].who,
            ),
    ensures
        taking(start, rest.remove(i), already, proceed, owner, which),
        forall|k: int| 0 <= k < i ==> !selects(#[trigger] rest.remove(i)[k], owner, which),
{
    removal(rest, i);
    let all = start.grants@;
    let left = rest.remove(i);
    let gone = rest[i];
    assert forall|k: int| 0 <= k < left.len() implies all.contains(#[trigger] left[k]) by {
        assert(rest.contains(left[k]));
    }
    // Only `gone` left.
    assert forall|j: int| 0 <= j < all.len() && rest.contains(#[trigger] all[j]) && all[j] != gone
        implies left.contains(all[j]) by {
        let k = choose|k: int| 0 <= k < rest.len() && rest[k] == all[j];
        let at = if k < i { k } else { k - 1 };
        assert(left[at] == rest[k]);
    }
    assert forall|k: int| 0 <= k < i implies !selects(#[trigger] left[k], owner, which) by {
        assert(left[k] == rest[k]);
    }
    assert forall|j: int, w: int|
        0 <= j < all.len() && 0 <= w < start.waiters@.len() && !left.contains(#[trigger] all[j]) && (
        #[trigger] start.waiters@[w]).who != all[j].owner && overlapping(
            start.waiters@[w].node@,
            all[j].node@,
        ) implies proceed.contains(start.waiters@[w].who) by {
        if rest.contains(all[j]) {
            assert(all[j] == gone);
        } else {
            assert(noted.contains(start.waiters@[w].who));
        }
    }
}

/// The selected grants, out.
fn take_out(s: Server, owner: OwnerId, which: Which, proceed: Vec<OwnerId>) -> (result: (
    Server,
    Vec<OwnerId>,
))
    requires
        disjoint(s.grants@),
        numbered(s.grants@, s.last),
    ensures
        result.0 == (Server { grants: result.0.grants, ..s }),
        numbered(result.0.grants@, s.last),
        taking(s, result.0.grants@, proceed@, result.1@, owner, which),
        forall|k: int|
            0 <= k < result.0.grants@.len() ==> !selects(#[trigger] result.0.grants@[k], owner, which),
{
    let ghost start = s;
    let ghost all = s.grants@;
    let ghost already = proceed@;
    let mut s = s;
    let mut proceed = proceed;
    let mut i: usize = 0;
    assert forall|k: int| 0 <= k < s.grants@.len() implies all.contains(#[trigger] s.grants@[k]) by {
        assert(all[k] == s.grants@[k]);
    }
    assert forall|j: int| 0 <= j < all.len() implies s.grants@.contains(#[trigger] all[j]) by {
        assert(s.grants@[j] == all[j]);
    }
    while i < s.grants.len()
        invariant
            i <= s.grants.len(),
            all == start.grants@,
            s == (Server { grants: s.grants, ..start }),
            numbered(s.grants@, s.last),
            taking(start, s.grants@, already, proceed@, owner, which),
            forall|k: int| 0 <= k < i ==> !selects(#[trigger] s.grants@[k], owner, which),
        decreases s.grants.len() - i,
    {
        if is_selected(&s.grants[i], owner, which) {
            let ghost rest = s.grants@;
            let ghost noted = proceed@;
            proof {
                removal(rest, i as int);
            }
            let gone = s.grants.remove(i);
            proceed = woken(&s.waiters, &gone.node, gone.owner, proceed);
            proof {
                one_gone(start, rest, already, noted, proceed@, owner, which, i as int);
            }
        } else {
            i += 1;
        }
    }
    (s, proceed)
}

/// Take the selected grants out, tell who waited, and forget what only they
/// had. Every grant goes through here, and none while a change of its owner
/// runs: no grant is free while a change under it does.
pub(super) fn drop_grants(s: Server, owner: OwnerId, which: Which, proceed: Vec<OwnerId>) -> (result: (
    Server,
    Vec<OwnerId>,
))
    requires
        !running(s.logs@, owner),
        disjoint(s.grants@),
        numbered(s.grants@, s.last),
        positions(s.logs@),
        unique(s.logs@),
        s.waiters@.len() <= super::MAX_WAITERS,
        s.cooled@.len() <= super::MAX_COOLED,
        folders(s.grants@) <= super::MAX_CHAINS,
        s.logs@.len() <= super::MAX_LOGS,
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.waiters == s.waiters,
        result.0.sleeping == s.sleeping,
        result.0.cooled == s.cooled,
        result.0.grace == s.grace,
        result.0.lease == s.lease,
        result.0.rooms == s.rooms,
        result.0.taken == s.taken,
        result.0.floor.0 >= s.floor.0,
        kept(result.0.grants@, s.grants@),
        result.0.grants@.len() <= s.grants@.len(),
        forall|i: int|
            0 <= i < s.grants@.len() && !selects(#[trigger] s.grants@[i], owner, which)
                ==> result.0.grants@.contains(s.grants@[i]),
        forall|i: int|
            0 <= i < result.0.grants@.len() ==> !selects(#[trigger] result.0.grants@[i], owner, which),
        forall|i: int|
            0 <= i < s.grants@.len() && selects(#[trigger] s.grants@[i], owner, which)
                ==> !result.0.grants@.contains(s.grants@[i]),
        (exists|i: int| 0 <= i < s.grants@.len() && selects(#[trigger] s.grants@[i], owner, which))
            ==> result.0.grants@.len() < s.grants@.len(),
        // Rows stay as they were, or go with their owner's last grant.
        forall|i: int|
            0 <= i < result.0.logs@.len() ==> s.logs@.contains(#[trigger] result.0.logs@[i]),
        forall|i: int|
            0 <= i < s.logs@.len() && has_owner(result.0.grants@, (#[trigger] s.logs@[i]).owner)
                ==> result.0.logs@.contains(s.logs@[i]),
        forall|o: OwnerId| proceed@.contains(o) ==> #[trigger] result.1@.contains(o),
        told(s, result.0.grants@, result.1@),
{
    let ghost all = s.grants@;
    let (s, proceed) = take_out(s, owner, which, proceed);
    let ghost rest = s.grants@;
    assert forall|j: int| 0 <= j < all.len() && selects(#[trigger] all[j], owner, which) implies !rest.contains(
        all[j],
    ) by {
        if rest.contains(all[j]) {
            let k = choose|k: int| 0 <= k < rest.len() && rest[k] == all[j];
            assert(selects(rest[k], owner, which));
        }
    }
    (settle(s), proceed)
}

/// Drop what an ending owner held once nothing of it is running and what ran
/// is durable, or never can be.
pub(super) fn ended(s: Server, i: usize, proceed: Vec<OwnerId>) -> (result: (Server, Reply, Vec<OwnerId>))
    requires
        inv(s),
        i < s.logs@.len(),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.waiters == s.waiters,
        result.0.sleeping == s.sleeping,
        result.0.cooled == s.cooled,
        result.0.lease == s.lease,
        kept(result.0.grants@, s.grants@),
        result.1 is Done || result.1 is Flush,
        // Only this owner's, and only if it is ending.
        forall|k: int|
            0 <= k < s.grants@.len() && !result.0.grants@.contains(#[trigger] s.grants@[k])
                ==> s.grants@[k].owner == s.logs@[i as int].owner && s.logs@[i as int].ending,
        // A row that stays is as it was.
        forall|k: int|
            0 <= k < result.0.logs@.len() ==> s.logs@.contains(#[trigger] result.0.logs@[k]),
        result.0.grants@.len() <= s.grants@.len(),
        result.0 != s ==> result.0.grants@.len() < s.grants@.len(),
        // It drops once nothing of it is under way.
        s.logs@[i as int].ending && s.logs@[i as int].started == s.logs@[i as int].applied
            && s.logs@[i as int].durable == s.logs@[i as int].applied && has_owner(
            s.grants@,
            s.logs@[i as int].owner,
        ) ==> result.0.grants@.len() < s.grants@.len(),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.0.logs@, o),
        forall|o: OwnerId| proceed@.contains(o) ==> #[trigger] result.2@.contains(o),
        told(s, result.0.grants@, result.2@),
{
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    assert(kept(s.grants@, s.grants@));
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|k: int| 0 <= k < s.logs@.len() implies s.logs@.contains(#[trigger] s.logs@[k]) by {}
    if !log.ending || log.started.0 > log.applied.0 {
        return (s, Reply::Done, proceed);
    }
    if log.durable.0 < log.applied.0 && !log.unsaved {
        return (s, Reply::Flush { owner: log.owner, upto: log.applied }, proceed);
    }
    // A row kept only to say what is durable has nothing to give up.
    if !owns(&s.grants, log.owner) {
        return (s, Reply::Done, proceed);
    }
    // One row for each owner, and this one's is not running.
    assert(!running(s.logs@, log.owner)) by {
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == log.owner implies s.logs@[k].started.0
            <= s.logs@[k].applied.0 by {
            if k < i {
                assert(s.logs@[k].owner != s.logs@[i as int].owner);
            } else if k > i {
                assert(s.logs@[i as int].owner != s.logs@[k].owner);
            }
        }
    }
    let ghost before = s;
    let (after, proceed) = drop_grants(s, log.owner, Which::All, proceed);
    proof {
        let g = choose|g: int|
            0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == log.owner;
        assert(selects(before.grants@[g], log.owner, Which::All));
        others_run_on(before, after, i as int);
    }
    (after, Reply::Done, proceed)
}

/// Dropping what an owner with nothing running held leaves every running owner
/// its grants and its row.
proof fn others_run_on(before: Server, after: Server, i: int)
    requires
        0 <= i < before.logs@.len(),
        unique(before.logs@),
        before.logs@[i].started.0 <= before.logs@[i].applied.0,
        forall|o: OwnerId| running(before.logs@, o) ==> #[trigger] has_owner(before.grants@, o),
        forall|k: int|
            0 <= k < before.grants@.len() && (#[trigger] before.grants@[k]).owner != before.logs@[i].owner
                ==> after.grants@.contains(before.grants@[k]),
        forall|k: int|
            0 <= k < before.logs@.len() && has_owner(after.grants@, (#[trigger] before.logs@[k]).owner)
                ==> after.logs@.contains(before.logs@[k]),
    ensures
        forall|o: OwnerId| running(before.logs@, o) ==> #[trigger] has_owner(after.grants@, o),
        forall|o: OwnerId| running(before.logs@, o) ==> #[trigger] running(after.logs@, o),
{
    let owner = before.logs@[i].owner;
    assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(
        after.grants@,
        o,
    ) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started.0 > before.logs@[k].applied.0;
        // One row for each owner, and this one's is not running.
        if k < i {
            assert(before.logs@[k].owner != before.logs@[i].owner);
        } else if k > i {
            assert(before.logs@[i].owner != before.logs@[k].owner);
        }
        assert(o != owner);
        assert(has_owner(before.grants@, o));
        let g = choose|g: int|
            0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == o;
        keeps(before.grants@, after.grants@, g, o);
    }
    assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] running(
        after.logs@,
        o,
    ) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started.0 > before.logs@[k].applied.0;
        assert(has_owner(after.grants@, o));
        assert(after.logs@.contains(before.logs@[k]));
        let j = choose|j: int| 0 <= j < after.logs@.len() && after.logs@[j] == before.logs@[k];
        assert(after.logs@[j].owner == o);
    }
}

pub(super) proof fn keeps(old_grants: Seq<Grant>, new: Seq<Grant>, g: int, owner: OwnerId)
    requires
        0 <= g < old_grants.len(),
        old_grants[g].owner == owner,
        new.contains(old_grants[g]),
    ensures
        has_owner(new, owner),
{
    let k = choose|k: int| 0 <= k < new.len() && new[k] == old_grants[g];
    assert(new[k].owner == owner);
}

/// The owner of row `i` is over: mark it, and drop what it can.
fn end_row(s: Server, i: usize, proceed: Vec<OwnerId>) -> (result: (Server, Reply, Vec<OwnerId>))
    requires
        inv(s),
        i < s.logs@.len(),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.waiters == s.waiters,
        result.0.sleeping == s.sleeping,
        result.0.lease == s.lease,
        kept(result.0.grants@, s.grants@),
        result.1 is Done || result.1 is Flush,
        forall|k: int|
            0 <= k < s.grants@.len() && !result.0.grants@.contains(#[trigger] s.grants@[k])
                ==> s.grants@[k].owner == s.logs@[i as int].owner,
        // Rows are as they were, but this one may now be ending.
        forall|k: int|
            0 <= k < result.0.logs@.len() ==> s.logs@.contains(#[trigger] result.0.logs@[k]) || (
            result.0.logs@[k] == (Log { ending: true, ..s.logs@[i as int] })),
        result.0.grants@.len() <= s.grants@.len(),
        s.logs@[i as int].started == s.logs@[i as int].applied && s.logs@[i as int].durable
            == s.logs@[i as int].applied && has_owner(s.grants@, s.logs@[i as int].owner)
            ==> result.0.grants@.len() < s.grants@.len(),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.0.logs@, o),
        forall|o: OwnerId| proceed@.contains(o) ==> #[trigger] result.2@.contains(o),
        told(s, result.0.grants@, result.2@),
{
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    let ghost before = s;
    let s = put(s, i, Log { ending: true, ..log });
    let ghost mid = s;
    proof {
        same_running(before.logs@, mid.logs@, i as int);
    }
    let (after, reply, proceed) = ended(s, i, proceed);
    assert forall|k: int| 0 <= k < after.logs@.len() implies before.logs@.contains(
        #[trigger] after.logs@[k],
    ) || after.logs@[k] == (Log { ending: true, ..before.logs@[i as int] }) by {
        let j = choose|j: int| 0 <= j < mid.logs@.len() && mid.logs@[j] == after.logs@[k];
        if j != i {
            assert(before.logs@[j] == mid.logs@[j]);
        }
    }
    (after, reply, proceed)
}

/// The sandbox is gone.
pub(super) fn owner_ended(s: Server, owner: OwnerId) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Done || result.1.reply is Flush,
        explained(s, Event::OwnerEnded { owner }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let mut s = s;
    let ghost start = s;
    s.waiters = forget(s.waiters, owner);
    let ghost forgot = s;
    match find_log(&s.logs, owner) {
        Some(i) => {
            let (after, reply, proceed) = end_row(s, i, Vec::new());
            proof {
                forgot_nothing(start, forgot, owner, after.grants@, proceed@);
            }
            (after, Out { reply, proceed })
        },
        None => {
            // With no row, no change of it runs.
            assert(!running(s.logs@, owner));
            let (after, proceed) = drop_grants(s, owner, Which::All, Vec::new());
            proof {
                assert forall|o: OwnerId| running(start.logs@, o) implies #[trigger] has_owner(
                    after.grants@,
                    o,
                ) by {
                    let k = choose|k: int|
                        0 <= k < start.logs@.len() && (#[trigger] start.logs@[k]).owner == o
                            && start.logs@[k].started.0 > start.logs@[k].applied.0;
                    assert(o != owner);
                    let g = choose|g: int|
                        0 <= g < start.grants@.len() && (#[trigger] start.grants@[g]).owner == o;
                    keeps(start.grants@, after.grants@, g, o);
                }
            }
            proof {
                forgot_nothing(start, forgot, owner, after.grants@, proceed@);
            }
            (after, Out { reply: Reply::Done, proceed })
        },
    }
}

/// Forgetting the ended owner's own waits loses nobody else's news.
proof fn forgot_nothing(
    start: Server,
    forgot: Server,
    owner: OwnerId,
    rest: Seq<Grant>,
    proceed: Seq<OwnerId>,
)
    requires
        told(forgot, rest, proceed),
        forgot.grants == start.grants,
        forall|w: int|
            0 <= w < start.waiters@.len() && (#[trigger] start.waiters@[w]).who != owner
                ==> forgot.waiters@.contains(start.waiters@[w]),
        forall|i: int|
            0 <= i < start.grants@.len() && !rest.contains(#[trigger] start.grants@[i])
                ==> start.grants@[i].owner == owner,
    ensures
        told(start, rest, proceed),
{
    assert forall|g: int, w: int|
        0 <= g < start.grants@.len() && 0 <= w < start.waiters@.len() && !rest.contains(
            #[trigger] start.grants@[g],
        ) && (#[trigger] start.waiters@[w]).who != start.grants@[g].owner && overlapping(
            start.waiters@[w].node@,
            start.grants@[g].node@,
        ) implies proceed.contains(start.waiters@[w].who) by {
        let v = choose|v: int| 0 <= v < forgot.waiters@.len() && forgot.waiters@[v] == start.waiters@[w];
        assert(forgot.grants@[g] == start.grants@[g]);
        assert(forgot.waiters@[v] == start.waiters@[w]);
    }
}

/// HELLO. Who says it in a later boot than the one that announced a sleep is
/// not asleep: that boot is gone, and nothing else would end its sleep.
pub(super) fn hello(
    s: Server,
    owner: OwnerId,
    principal: Principal,
    boot: Boot,
) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Greeted || result.1.reply is Unknown || result.1.reply is NotYours || result.1.reply is Wait
            || result.1.reply is Flush || result.1.reply is Done || result.1.reply is Stale
            || result.1.reply is Failed,
        explained(s, Event::Hello { owner, principal, boot }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
        // A boot above the last is told `upto` only once that much is durable.
        result.1.reply matches Reply::Greeted { upto, .. } ==> forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner && boot.0
                > s.logs@[k].boot.0 ==> upto.0 <= s.logs@[k].durable.0,
        // It is told of a restart exactly where its log was read from disk.
        result.1.reply matches Reply::Greeted { restarted: said, .. } ==> said == restarted(
            s.logs@,
            owner,
        ),
        !(result.1.reply is NotYours) ==> forall|k: int|
            0 <= k < result.0.sleeping@.len() && (#[trigger] result.0.sleeping@[k]).owner == owner
                ==> result.0.sleeping@[k].boot.0 >= boot.0,
{
    let (mut after, out) = greet(s, owner, principal, boot);
    if !matches!(out.reply, Reply::NotYours) {
        after.sleeping = woken_sleepers(after.sleeping, owner, Some(boot));
    }
    (after, out)
}

/// HELLO, but for sleeps. A higher boot is taken once the old one's last change
/// has run and is durable, so the two never share a position, and what older
/// boots held is recalled.
fn greet(
    s: Server,
    owner: OwnerId,
    principal: Principal,
    boot: Boot,
) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Greeted || result.1.reply is Unknown || result.1.reply is NotYours || result.1.reply is Wait
            || result.1.reply is Flush || result.1.reply is Done || result.1.reply is Stale
            || result.1.reply is Failed,
        explained(s, Event::Hello { owner, principal, boot }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
        // A boot above the last is told `upto` only once that much is durable.
        result.1.reply matches Reply::Greeted { upto, .. } ==> forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner && boot.0
                > s.logs@[k].boot.0 ==> upto.0 <= s.logs@[k].durable.0,
        result.1.reply matches Reply::Greeted { restarted: said, .. } ==> said == restarted(
            s.logs@,
            owner,
        ),
{
    let ghost event = Event::Hello { owner, principal, boot };
    assert(kept(s.grants@, s.grants@));
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    let none = Vec::new();
    let Some(i) = find_log(&s.logs, owner) else {
        let upto = s.floor;
        return (s, Out { reply: Reply::Unknown { boot, upto }, proceed: none });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    if log.principal.0 != principal.0 {
        return (s, Out { reply: Reply::NotYours, proceed: none });
    }
    // Late, from a boot older than the one already heard of.
    if boot.0 < log.boot.0 {
        return (s, Out { reply: Reply::Done, proceed: none });
    }
    let newer = boot.0 > log.boot.0;
    if let Some(failure) = log.failed {
        let reply = Reply::Failed { position: failure.position, errno: failure.errno };
        // A new boot has nothing of what failed: the owner is over.
        if newer {
            let (after, done, proceed) = end_row(s, i, none);
            let reply = if matches!(done, Reply::Flush { .. }) { done } else { reply };
            assert(failed(s.logs@, owner));
            return (after, Out { reply, proceed });
        }
        return (s, Out { reply, proceed: none });
    }
    if log.ending {
        return (s, Out { reply: Reply::Stale { number: GrantId(0) }, proceed: none });
    }
    if newer && log.started.0 > log.applied.0 {
        let ghost earlier = s;
        let s = put(s, i, Log { asked: log.started, heard: true, ..log });
        proof {
            same_running(earlier.logs@, s.logs@, i as int);
            assert forall|o: OwnerId| running(earlier.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
                assert(running(s.logs@, o));
            }
        }
        return (s, Out { reply: Reply::Wait, proceed: none });
    }
    if newer && log.durable.0 < log.applied.0 {
        return (s, Out { reply: Reply::Flush { owner, upto: log.applied }, proceed: none });
    }
    let said = log.restarted;
    assert(said == restarted(s.logs@, owner)) by {
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies k == i by {
            if k < i {
                assert(s.logs@[k].owner != s.logs@[i as int].owner);
            } else if k > i {
                assert(s.logs@[i as int].owner != s.logs@[k].owner);
            }
        }
    }
    let taken = if newer { Log { boot, ..log } } else { log };
    let ghost before = s;
    let mut s = put(s, i, Log { heard: true, lapsed: false, ..taken });
    let upto = log.applied;
    proof {
        same_running(before.logs@, s.logs@, i as int);
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
            assert(running(s.logs@, o));
        }
    }
    // What it held before, it holds no longer: each comes back once nothing
    // is left to send under it.
    if newer {
        s.recalled = recall_all(&s.grants, s.recalled, owner);
    }
    (s, Out { reply: Reply::Greeted { boot, upto, restarted: said }, proceed: none })
}

/// Replacing a row without touching how far it got leaves what runs running.
pub(super) proof fn same_running(before: Seq<Log>, after: Seq<Log>, i: int)
    requires
        0 <= i < before.len(),
        after == before.update(i, after[i]),
        after[i].owner == before[i].owner,
        after[i].started == before[i].started,
        after[i].applied == before[i].applied,
    ensures
        forall|o: OwnerId| running(before, o) ==> #[trigger] running(after, o),
{
    assert forall|o: OwnerId| running(before, o) implies #[trigger] running(after, o) by {
        let k = choose|k: int|
            0 <= k < before.len() && (#[trigger] before[k]).owner == o && before[k].started.0
                > before[k].applied.0;
        assert(after[k].owner == o && after[k].started.0 > after[k].applied.0);
    }
}

pub(super) fn sync_done(s: Server, owner: OwnerId, upto: Position) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Synced || result.1.reply is Done || result.1.reply is Flush,
        result.1.reply matches Reply::Synced { upto: ran } ==> exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && ran.0
                <= s.logs@[i].applied.0,
        explained(s, Event::SyncDone { owner, upto }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let ghost event = Event::SyncDone { owner, upto };
    assert(kept(s.grants@, s.grants@));
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    let none = Vec::new();
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Out { reply: Reply::Done, proceed: none });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    // Never past what has run.
    let upto = if upto.0 < log.applied.0 { upto } else { log.applied };
    let durable = if log.durable.0 < upto.0 { upto } else { log.durable };
    // A silent owner has nothing that is not durable.
    let ghost before = s;
    let mut s = put(s, i, Log { durable, flushing: false, ..log });
    // What is saved is not run again.
    s.taken = saved(&s.taken, owner, durable);
    let ghost mid = s;
    proof {
        same_running(before.logs@, mid.logs@, i as int);
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(mid.grants@, o) by {
            assert(running(mid.logs@, o));
        }
    }
    if log.ending {
        let (after, reply, proceed) = ended(s, i, none);
        assert(ending(before.logs@, owner));
        return (after, Out { reply, proceed });
    }
    let reply = Reply::Synced { upto: durable };
    assert(s.logs@[i as int].owner == owner);
    // A SYNC that found this flush out asks again.
    let mut none = none;
    none.push(owner);
    (s, Out { reply, proceed: none })
}

/// The volume could not be flushed: nothing waits for ever.
pub(super) fn sync_failed(s: Server, owner: OwnerId) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Done || result.1.reply is Failed || result.1.reply is Flush,
        explained(s, Event::SyncFailed { owner }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let ghost event = Event::SyncFailed { owner };
    assert(kept(s.grants@, s.grants@));
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    let mut proceed = Vec::new();
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Out { reply: Reply::Done, proceed });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    let next = if log.durable.0 < u64::MAX { log.durable.0 + 1 } else { log.durable.0 };
    let failure = match log.failed {
        Some(failure) => failure,
        None => super::Failure { position: Position(next), errno: 5 },
    };
    let ghost before = s;
    let s = put(s, i, Log { failed: Some(failure), unsaved: true, ending: true, flushing: false, ..log });
    let ghost mid = s;
    proof {
        same_running(before.logs@, mid.logs@, i as int);
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(mid.grants@, o) by {
            assert(running(mid.logs@, o));
        }
    }
    proceed.push(owner);
    let reply = Reply::Failed { position: failure.position, errno: failure.errno };
    let (after, done, proceed) = ended(s, i, proceed);
    let reply = if matches!(done, Reply::Flush { .. }) { done } else { reply };
    (after, Out { reply, proceed })
}

/// Whether somebody else waits for something `owner` holds.
fn has_rival(s: &Server, owner: OwnerId) -> (result: bool)
    ensures
        result ==> rival(*s, owner),
{
    let mut g: usize = 0;
    while g < s.grants.len()
        decreases s.grants@.len() - g,
    {
        if s.grants[g].owner.0 == owner.0 {
            let mut w: usize = 0;
            while w < s.waiters.len()
                invariant
                    g < s.grants@.len(),
                    s.grants@[g as int].owner == owner,
                decreases s.waiters@.len() - w,
            {
                if s.waiters[w].who.0 != owner.0 && overlaps(&s.waiters[w].node, &s.grants[g].node) {
                    assert(s.waiters@[w as int].who != owner);
                    return true;
                }
                w += 1;
            }
        }
        g += 1;
    }
    false
}

/// State's lease of `owner` ran out. It keeps everything unless somebody is in
/// its way.
pub(super) fn lapsed(s: Server, owner: OwnerId) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Done || result.1.reply is Flush,
        explained(s, Event::Lapsed { owner }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    assert(kept(s.grants@, s.grants@));
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    let none = Vec::new();
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Out { reply: Reply::Done, proceed: none });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    let wanted = has_rival(&s, owner);
    let ghost before = s;
    let s = put(s, i, Log { lapsed: true, ..log });
    let ghost mid = s;
    proof {
        same_running(before.logs@, mid.logs@, i as int);
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(mid.grants@, o) by {
            assert(running(mid.logs@, o));
        }
    }
    if !wanted && !log.ending {
        return (s, Out { reply: Reply::Done, proceed: none });
    }
    let (after, reply, proceed) = end_row(s, i, none);
    assert(log.ending ==> ending(before.logs@, owner));
    proof {
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(
            after.grants@,
            o,
        ) by {
            assert(running(mid.logs@, o));
        }
    }
    (after, Out { reply, proceed })
}

/// News of two drops one after the other adds up.
pub(super) proof fn chain(
    first: Server,
    second: Server,
    before: Seq<OwnerId>,
    after: Seq<OwnerId>,
    rest: Seq<Grant>,
)
    requires
        told(first, second.grants@, before),
        told(second, rest, after),
        second.waiters == first.waiters,
        forall|o: OwnerId| before.contains(o) ==> #[trigger] after.contains(o),
    ensures
        told(first, rest, after),
{
    assert forall|g: int, w: int|
        0 <= g < first.grants@.len() && 0 <= w < first.waiters@.len() && !rest.contains(
            #[trigger] first.grants@[g],
        ) && (#[trigger] first.waiters@[w]).who != first.grants@[g].owner && overlapping(
            first.waiters@[w].node@,
            first.grants@[g].node@,
        ) implies after.contains(first.waiters@[w].who) by {
        if second.grants@.contains(first.grants@[g]) {
            let k = choose|k: int| 0 <= k < second.grants@.len() && second.grants@[k] == first.grants@[g];
            assert(second.waiters@[w] == first.waiters@[w]);
            assert(!rest.contains(second.grants@[k]));
        } else {
            assert(before.contains(first.waiters@[w].who));
        }
    }
}

/// Grace is over: who has not come back is lapsed, not ended. It keeps what
/// it holds until somebody else is in the way.
pub(super) fn grace_over(s: Server) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.0.waiters == s.waiters,
        result.1.reply is Done,
        result.1.proceed@.len() == 0,
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.0.logs@, o),
{
    let ghost before = s;
    let mut s = s;
    s.grace = false;
    let mut logs = s.logs;
    let ghost all = before.logs@;
    let mut i: usize = 0;
    while i < logs.len()
        invariant
            i <= logs.len() == all.len(),
            forall|k: int|
                0 <= k < i ==> #[trigger] logs@[k] == (if all[k].heard {
                    all[k]
                } else {
                    Log { lapsed: true, ..all[k] }
                }),
            forall|k: int| i <= k < logs@.len() ==> #[trigger] logs@[k] == all[k],
        decreases logs.len() - i,
    {
        let log = logs[i];
        if !log.heard {
            logs.set(i, Log { lapsed: true, ..log });
        }
        i += 1;
    }
    s.logs = logs;
    proof {
        assert forall|k: int| 0 <= k < s.logs@.len() implies super::sound(#[trigger] s.logs@[k]) by {
            assert(super::sound(all[k]));
        }
        assert forall|a: int, b: int| 0 <= a < b < s.logs@.len() implies (#[trigger] s.logs@[a]).owner
            != (#[trigger] s.logs@[b]).owner by {
            assert(all[a].owner != all[b].owner);
        }
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).started.0 > s.logs@[k].applied.0
                implies has_owner(s.grants@, s.logs@[k].owner) by {
            assert(all[k].started.0 > all[k].applied.0);
        }
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] running(s.logs@, o) by {
            let k = choose|k: int|
                0 <= k < all.len() && (#[trigger] all[k]).owner == o && all[k].started.0
                    > all[k].applied.0;
            assert(s.logs@[k].owner == o && s.logs@[k].started.0 > s.logs@[k].applied.0);
        }
    }
    (s, Out { reply: Reply::Done, proceed: Vec::new() })
}

}
