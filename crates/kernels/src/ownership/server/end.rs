//! Where grants are dropped, and an owner's end.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::list::{find_log, forget, removal, woken};
use super::log::put;
use super::tidy::settle;
use super::{Grant, Log, Out, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{
    Event, disjoint, ending, explained, has_owner, inv, kept, numbered, of_old_boot, positions,
    rival, running, sound, told, unheard, unique,
};
#[cfg(verus_keep_ghost)]
use super::failed;
use crate::ownership::{Boot, GrantId, OwnerId, Position, Principal, overlaps};
#[cfg(verus_keep_ghost)]
use crate::ownership::overlapping;

verus! {

/// Which of an owner's grants.
#[derive(Clone, Copy)]
pub(super) enum Which {
    All,
    One(GrantId),
    /// Those made before this boot.
    Before(Boot),
}

pub(super) open spec fn selects(grant: Grant, owner: OwnerId, which: Which) -> bool {
    grant.owner == owner && match which {
        Which::All => true,
        Which::One(number) => grant.number == number,
        Which::Before(boot) => grant.boot.0 < boot.0,
    }
}

fn is_selected(grant: &Grant, owner: OwnerId, which: Which) -> (result: bool)
    ensures
        result == selects(*grant, owner, which),
{
    grant.owner.0 == owner.0 && match which {
        Which::All => true,
        Which::One(number) => grant.number.0 == number.0,
        Which::Before(boot) => grant.boot.0 < boot.0,
    }
}

/// Every grant `waiters` waits on among the dropped is in `told`.
pub(super) open spec fn heard_of(s: Server, rest: Seq<Grant>, proceed: Seq<OwnerId>) -> bool {
    told(s, rest, proceed)
}

/// Take the selected grants out, tell who waited, and forget what only they
/// had.
pub(super) fn drop_grants(s: Server, owner: OwnerId, which: Which, proceed: Vec<OwnerId>) -> (result: (
    Server,
    Vec<OwnerId>,
))
    requires
        disjoint(s.grants@),
        numbered(s.grants@, s.last),
        positions(s.logs@),
        unique(s.logs@),
        s.waiters@.len() <= super::MAX_WAITERS,
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.waiters == s.waiters,
        result.0.sleeping == s.sleeping,
        result.0.cooled == s.cooled,
        result.0.grace == s.grace,
        result.0.lease == s.lease,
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
            i <= s.grants.len() <= all.len(),
            s == (Server { grants: s.grants, ..start }),
            disjoint(s.grants@),
            numbered(s.grants@, s.last),
            kept(s.grants@, all),
            forall|k: int| 0 <= k < i ==> !selects(#[trigger] s.grants@[k], owner, which),
            forall|j: int|
                0 <= j < all.len() && !selects(#[trigger] all[j], owner, which)
                    ==> s.grants@.contains(all[j]),
            (exists|j: int| 0 <= j < all.len() && selects(#[trigger] all[j], owner, which)
                && !s.grants@.contains(all[j])) ==> s.grants@.len() < all.len(),
            forall|o: OwnerId| already.contains(o) ==> #[trigger] proceed@.contains(o),
            forall|j: int, w: int|
                0 <= j < all.len() && 0 <= w < start.waiters@.len() && !s.grants@.contains(
                    #[trigger] all[j],
                ) && (#[trigger] start.waiters@[w]).who != all[j].owner && overlapping(
                    start.waiters@[w].node@,
                    all[j].node@,
                ) ==> proceed@.contains(start.waiters@[w].who),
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
            assert forall|k: int| 0 <= k < s.grants@.len() implies all.contains(#[trigger] s.grants@[k]) by {
                assert(rest.contains(s.grants@[k]));
            }
            // Only `gone` left.
            assert forall|j: int| 0 <= j < all.len() && rest.contains(#[trigger] all[j]) && all[j]
                != gone implies s.grants@.contains(all[j]) by {
                let k = choose|k: int| 0 <= k < rest.len() && rest[k] == all[j];
                let at = if k < i { k } else { k - 1 };
                assert(s.grants@[at] == rest[k]);
            }
            assert forall|k: int| 0 <= k < i implies !selects(#[trigger] s.grants@[k], owner, which) by {
                assert(s.grants@[k] == rest[k]);
            }
            assert forall|j: int, w: int|
                0 <= j < all.len() && 0 <= w < start.waiters@.len() && !s.grants@.contains(
                    #[trigger] all[j],
                ) && (#[trigger] start.waiters@[w]).who != all[j].owner && overlapping(
                    start.waiters@[w].node@,
                    all[j].node@,
                ) implies proceed@.contains(start.waiters@[w].who) by {
                if rest.contains(all[j]) {
                    assert(all[j] == gone);
                } else {
                    assert(noted.contains(start.waiters@[w].who));
                }
            }
        } else {
            i += 1;
        }
    }
    let ghost rest = s.grants@;
    assert forall|k: int| 0 <= k < rest.len() implies !selects(#[trigger] rest[k], owner, which) by {}
    assert forall|j: int| 0 <= j < all.len() && selects(#[trigger] all[j], owner, which) implies !rest.contains(
        all[j],
    ) by {
        if rest.contains(all[j]) {
            let k = choose|k: int| 0 <= k < rest.len() && rest[k] == all[j];
            assert(selects(rest[k], owner, which));
        }
    }
    let s = settle(s);
    (s, proceed)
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
            && s.logs@[i as int].durable == s.logs@[i as int].applied ==> result.0.grants@.len()
            < s.grants@.len(),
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
    // Every row belongs to a grant.
    assert(has_owner(s.grants@, s.logs@[i as int].owner));
    let ghost before = s;
    let (after, proceed) = drop_grants(s, log.owner, Which::All, proceed);
    proof {
        let g = choose|g: int|
            0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == log.owner;
        assert(selects(before.grants@[g], log.owner, Which::All));
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(
            after.grants@,
            o,
        ) by {
            let k = choose|k: int|
                0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                    && before.logs@[k].started.0 > before.logs@[k].applied.0;
            // One row for each owner, and this one's is not running.
            if k < i {
                assert(before.logs@[k].owner != before.logs@[i as int].owner);
            } else if k > i {
                assert(before.logs@[i as int].owner != before.logs@[k].owner);
            }
            assert(o != log.owner);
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
    (after, Reply::Done, proceed)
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
            == s.logs@[i as int].applied ==> result.0.grants@.len() < s.grants@.len(),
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

/// HELLO. A higher boot is taken once the old one's last change has run and is
/// durable, so the two never share a position, and what older boots held goes
/// once the tail this one kept is durable.
pub(super) fn hello(
    s: Server,
    owner: OwnerId,
    principal: Principal,
    boot: Boot,
    tail: Position,
) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Greeted || result.1.reply is NotYours || result.1.reply is Wait
            || result.1.reply is Flush || result.1.reply is Done || result.1.reply is Stale
            || result.1.reply is Failed,
        explained(s, Event::Hello { owner, principal, boot, tail }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let ghost event = Event::Hello { owner, principal, boot, tail };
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
        return (s, Out { reply: Reply::Greeted { boot, upto }, proceed: none });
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
    let taken = if newer { Log { boot, tail, ..log } } else { log };
    let ghost before = s;
    let s = put(s, i, Log { heard: true, lapsed: false, ..taken });
    let ghost mid = s;
    let upto = log.applied;
    proof {
        same_running(before.logs@, mid.logs@, i as int);
    }
    if !newer || taken.durable.0 < taken.tail.0 {
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(mid.grants@, o) by {
            assert(running(mid.logs@, o));
        }
        return (s, Out { reply: Reply::Greeted { boot, upto }, proceed: none });
    }
    let (after, proceed) = drop_grants(s, owner, Which::Before(boot), none);
    proof {
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(
            after.grants@,
            o,
        ) by {
            let k = choose|k: int|
                0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                    && before.logs@[k].started.0 > before.logs@[k].applied.0;
            if k < i {
                assert(before.logs@[k].owner != before.logs@[i as int].owner);
            } else if k > i {
                assert(before.logs@[i as int].owner != before.logs@[k].owner);
            }
            assert(o != owner);
            let g = choose|g: int|
                0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == o;
            keeps(before.grants@, after.grants@, g, o);
        }
    }
    (after, Out { reply: Reply::Greeted { boot, upto }, proceed })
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
    let s = put(s, i, Log { durable, ..log });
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
    // What is running may be under an old grant if this boot holds none yet.
    if durable.0 < log.tail.0 || log.started.0 > log.applied.0 && !holds_since(
        &s.grants,
        owner,
        log.boot,
    ) {
        return (s, Out { reply, proceed: none });
    }
    let (after, proceed) = drop_grants(s, owner, Which::Before(log.boot), none);
    proof {
        assert forall|k: int| 0 <= k < before.grants@.len() && !after.grants@.contains(
            #[trigger] before.grants@[k],
        ) implies super::may_drop(before, event, before.grants@[k]) by {
            assert(selects(before.grants@[k], owner, Which::Before(log.boot)));
            assert(of_old_boot(before.logs@, before.grants@[k]));
        }
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(
            after.grants@,
            o,
        ) by {
            assert(running(mid.logs@, o));
            let k = choose|k: int|
                0 <= k < mid.logs@.len() && (#[trigger] mid.logs@[k]).owner == o
                    && mid.logs@[k].started.0 > mid.logs@[k].applied.0;
            let g = if o == owner {
                if k < i {
                    assert(mid.logs@[k].owner != mid.logs@[i as int].owner);
                } else if k > i {
                    assert(mid.logs@[i as int].owner != mid.logs@[k].owner);
                }
                choose|g: int|
                    0 <= g < mid.grants@.len() && (#[trigger] mid.grants@[g]).owner == owner
                        && mid.grants@[g].boot.0 >= log.boot.0
            } else {
                choose|g: int| 0 <= g < mid.grants@.len() && (#[trigger] mid.grants@[g]).owner == o
            };
            keeps(mid.grants@, after.grants@, g, o);
        }
    }
    (after, Out { reply, proceed })
}

/// Whether `owner` has a grant made in `boot` or later.
fn holds_since(grants: &Vec<Grant>, owner: OwnerId, boot: Boot) -> (result: bool)
    ensures
        result ==> exists|g: int|
            0 <= g < grants@.len() && (#[trigger] grants@[g]).owner == owner && grants@[g].boot.0
                >= boot.0,
{
    let mut i: usize = 0;
    while i < grants.len()
        decreases grants@.len() - i,
    {
        if grants[i].owner.0 == owner.0 && grants[i].boot.0 >= boot.0 {
            return true;
        }
        i += 1;
    }
    false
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
    let s = put(s, i, Log { failed: Some(failure), unsaved: true, ..log });
    let ghost mid = s;
    proof {
        same_running(before.logs@, mid.logs@, i as int);
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(mid.grants@, o) by {
            assert(running(mid.logs@, o));
        }
    }
    proceed.push(owner);
    let reply = Reply::Failed { position: failure.position, errno: failure.errno };
    if !log.ending {
        return (s, Out { reply, proceed });
    }
    let (after, done, proceed) = ended(s, i, proceed);
    assert(ending(before.logs@, owner));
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

/// The first owner that has not said HELLO.
fn silent(logs: &Vec<Log>) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < logs@.len() && !logs@[i as int].heard,
{
    let mut i: usize = 0;
    while i < logs.len()
        decreases logs@.len() - i,
    {
        if !logs[i].heard {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Grace is over: who has not come back is over too.
pub(super) fn grace_over(s: Server) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Done,
        explained(s, Event::GraceOver, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let mut s = s;
    s.grace = false;
    let ghost start = s;
    let mut proceed = Vec::new();
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    loop
        invariant
            inv(s),
            s.last == start.last,
            s.waiters == start.waiters,
            kept(s.grants@, start.grants@),
            explained(start, Event::GraceOver, s.grants@),
            told(start, s.grants@, proceed@),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] running(s.logs@, o),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] has_owner(s.grants@, o),
            // A row not heard from was so from the start.
            forall|k: int|
                0 <= k < s.logs@.len() && !(#[trigger] s.logs@[k]).heard ==> unheard(
                    start.logs@,
                    s.logs@[k].owner,
                ),
        ensures
            inv(s),
            s.last == start.last,
            kept(s.grants@, start.grants@),
            explained(start, Event::GraceOver, s.grants@),
            told(start, s.grants@, proceed@),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] has_owner(s.grants@, o),
        decreases s.grants@.len(),
    {
        let Some(i) = silent(&s.logs) else {
            break;
        };
        assert(sound(s.logs@[i as int]));
        let ghost here = s;
        let ghost noted = proceed@;
        let (after, _reply, more) = end_row(s, i, proceed);
        s = after;
        proceed = more;
        proof {
            chain(start, here, noted, proceed@, s.grants@);
            assert forall|k: int| 0 <= k < s.grants@.len() implies start.grants@.contains(
                #[trigger] s.grants@[k],
            ) by {
                assert(here.grants@.contains(s.grants@[k]));
                let j = choose|j: int| 0 <= j < here.grants@.len() && here.grants@[j] == s.grants@[k];
                assert(start.grants@.contains(here.grants@[j]));
            }
            assert forall|k: int| 0 <= k < start.grants@.len() && !s.grants@.contains(
                #[trigger] start.grants@[k],
            ) implies super::may_drop(start, Event::GraceOver, start.grants@[k]) by {
                if here.grants@.contains(start.grants@[k]) {
                    let j = choose|j: int|
                        0 <= j < here.grants@.len() && here.grants@[j] == start.grants@[k];
                    assert(!s.grants@.contains(here.grants@[j]));
                    assert(unheard(start.logs@, here.logs@[i as int].owner));
                }
            }
            assert forall|k: int| 0 <= k < s.logs@.len() && !(#[trigger] s.logs@[k]).heard implies unheard(
                start.logs@,
                s.logs@[k].owner,
            ) by {
                if here.logs@.contains(s.logs@[k]) {
                    let j = choose|j: int| 0 <= j < here.logs@.len() && here.logs@[j] == s.logs@[k];
                } else {
                    assert(s.logs@[k].owner == here.logs@[i as int].owner);
                }
            }
        }
    }
    (s, Out { reply: Reply::Done, proceed })
}

}
