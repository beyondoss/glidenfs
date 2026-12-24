//! Someone without a grant is about to touch what a holder has, and the
//! platform's news.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::end::chain;
use super::end::ended;
use super::list::{
    cool, expire, find_log, forget, gave_up, recall_one, served, waiting, with, without,
};
use super::log::put;
use super::{Event, Grant, Log, Out, Reply, Server, Waiter};
#[cfg(verus_keep_ghost)]
use super::{
    MAX_WAITERS, explained, gone_quiet, has_owner, in_the_way, inv, kept, numbers, running, sound,
    told,
};
use crate::ownership::{COOL_MS, GrantId, Millis, Node, OwnerId, is_covered};

verus! {

/// The first grant in the way of any of `touched`.
fn blocker(grants: &Vec<Grant>, who: OwnerId, touched: &Vec<Node>, moves: bool) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len(),
        found is None ==> forall|i: int, t: int|
            0 <= i < grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            ),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int, t: int|
                0 <= k < i && 0 <= t < touched@.len() ==> !in_the_way(
                    #[trigger] grants@[k],
                    who,
                    (#[trigger] touched@[t])@,
                    moves,
                ),
        decreases grants.len() - i,
    {
        let grant = &grants[i];
        let mut t: usize = 0;
        while t < touched.len()
            invariant
                i < grants.len(),
                *grant == grants@[i as int],
                t <= touched.len(),
                forall|u: int|
                    0 <= u < t ==> !in_the_way(*grant, who, (#[trigger] touched@[u])@, moves),
            decreases touched.len() - t,
        {
            if (grant.owner.0 != who.0 && (touched[t].len() == 0 || is_covered(
                &grant.node,
                &touched[t],
            ))) || (moves && is_covered(&touched[t], &grant.node)) {
                return Some(i);
            }
            t += 1;
        }
        i += 1;
    }
    None
}

/// Whether an access that moves nothing has nothing to settle: no grant is in
/// its way and nothing is remembered of who asks. [`access`] then admits it and
/// changes nothing, so a shell may ask this of a copy of the grants and waiters
/// instead of taking a step.
pub open spec fn clear_of(
    grants: Seq<Grant>,
    waiters: Seq<Waiter>,
    who: OwnerId,
    touched: Seq<Node>,
) -> bool {
    &&& forall|i: int, t: int|
        0 <= i < grants.len() && 0 <= t < touched.len() ==> !in_the_way(
            #[trigger] grants[i],
            who,
            (#[trigger] touched[t])@,
            false,
        )
    &&& forall|w: int| 0 <= w < waiters.len() ==> (#[trigger] waiters[w]).who != who
}

pub fn clear(grants: &Vec<Grant>, waiters: &Vec<Waiter>, who: OwnerId, touched: &Vec<Node>) -> (result:
    bool)
    ensures
        result == clear_of(grants@, waiters@, who, touched@),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int, t: int|
                0 <= k < i && 0 <= t < touched@.len() ==> !in_the_way(
                    #[trigger] grants@[k],
                    who,
                    (#[trigger] touched@[t])@,
                    false,
                ),
        decreases grants.len() - i,
    {
        let grant = &grants[i];
        let mut t: usize = 0;
        while t < touched.len()
            invariant
                i < grants.len(),
                *grant == grants@[i as int],
                t <= touched.len(),
                forall|u: int|
                    0 <= u < t ==> !in_the_way(*grant, who, (#[trigger] touched@[u])@, false),
            decreases touched.len() - t,
        {
            if grant.owner.0 != who.0 && (touched[t].len() == 0 || is_covered(
                &grant.node,
                &touched[t],
            )) {
                assert(in_the_way(grants@[i as int], who, touched@[t as int]@, false));
                return false;
            }
            t += 1;
        }
        i += 1;
    }
    let mut w: usize = 0;
    while w < waiters.len()
        invariant
            w <= waiters.len(),
            forall|k: int| 0 <= k < w ==> (#[trigger] waiters@[k]).who != who,
        decreases waiters.len() - w,
    {
        if waiters[w].who.0 == who.0 {
            assert(waiters@[w as int].who == who);
            return false;
        }
        w += 1;
    }
    true
}

/// Who asked waits, and is remembered.
fn wait_for(s: Server, who: OwnerId, touched: &Vec<Node>, now: Millis) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        result == (Server { waiters: result.waiters, ..s }),
{
    let ghost start = s;
    let mut s = s;
    let until = Millis(now.0.saturating_add(s.lease.0));
    let mut t: usize = 0;
    while t < touched.len()
        invariant
            t <= touched.len(),
            s == (Server { waiters: s.waiters, ..start }),
            s.waiters@.len() <= MAX_WAITERS,
        decreases touched.len() - t,
    {
        s.waiters = waiting(s.waiters, who, &touched[t], until);
        t += 1;
    }
    s
}

/// Take back the grant at `i`.
fn recall(s: Server, i: usize, now: Millis) -> (result: Server)
    requires
        inv(s),
        i < s.grants@.len(),
    ensures
        inv(result),
        result == (Server { recalled: result.recalled, cooled: result.cooled, ..s }),
{
    let mut s = s;
    let until = Millis(now.0.saturating_add(COOL_MS));
    s.cooled = cool(s.cooled, &s.grants[i].node, until);
    s.recalled = recall_one(&s.grants, s.recalled, i);
    s
}

/// Where the lapsed or ending owner of the grant at `i` has its row, if `who`
/// is somebody else.
fn quiet(s: &Server, i: usize, who: OwnerId) -> (found: Option<usize>)
    requires
        i < s.grants@.len(),
    ensures
        found matches Some(l) ==> l < s.logs@.len() && s.grants@[i as int].owner != who
            && s.logs@[l as int].owner == s.grants@[i as int].owner && (s.logs@[l as int].lapsed
            || s.logs@[l as int].ending),
{
    let owner = s.grants[i].owner;
    if owner.0 == who.0 {
        return None;
    }
    let l = find_log(&s.logs, owner)?;
    if s.logs[l].lapsed || s.logs[l].ending {
        Some(l)
    } else {
        None
    }
}

/// An access runs with no grant in its way. A lapsed owner in the way is over;
/// any other is taken back.
#[verifier::loop_isolation(false)]
pub(super) fn access(s: Server, who: OwnerId, touched: Vec<Node>, moves: bool, now: Millis) -> (result: (
    Server,
    Out,
))
    requires
        inv(s),
    ensures
        inv(result.0),
        !moves && clear_of(s.grants@, s.waiters@, who, touched@) ==> result.0 == s
            && result.1.reply is Admit && result.1.proceed@.len() == 0,
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Admit || result.1.reply is Wait || result.1.reply is Flush,
        explained(s, Event::Access { who, touched, moves }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
        result.1.reply is Admit ==> forall|i: int, t: int|
            0 <= i < result.0.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] result.0.grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            ),
{
    let ghost start = s;
    let ghost event = Event::Access { who, touched, moves };
    let mut s = s;
    let mut proceed = Vec::new();
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    if !moves && clear(&s.grants, &s.waiters, who, &touched) {
        return (s, Out { reply: Reply::Admit, proceed });
    }
    loop
        invariant
            inv(s),
            !(!moves && clear_of(start.grants@, start.waiters@, who, touched@)),
            s.last == start.last,
            s.waiters == start.waiters,
            event == (Event::Access { who, touched, moves }),
            kept(s.grants@, start.grants@),
            explained(start, event, s.grants@),
            told(start, s.grants@, proceed@),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] running(s.logs@, o),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] has_owner(s.grants@, o),
            // Quiet now was quiet from the start.
            forall|k: int|
                0 <= k < s.logs@.len() && ((#[trigger] s.logs@[k]).lapsed || s.logs@[k].ending)
                    ==> gone_quiet(start.logs@, s.logs@[k].owner),
        decreases s.grants@.len(),
    {
        let Some(i) = blocker(&s.grants, who, &touched, moves) else {
            s.waiters = served(s.waiters, who, &touched);
            return (s, Out { reply: Reply::Admit, proceed });
        };
        let Some(l) = quiet(&s, i, who) else {
            let s = recall(s, i, now);
            let s = wait_for(s, who, &touched, now);
            return (s, Out { reply: Reply::Wait, proceed });
        };
        let log = s.logs[l];
        assert(sound(s.logs@[l as int]));
        let ghost here = s;
        let s1 = put(s, l, Log { ending: true, ..log });
        let ghost marked = s1;
        proof {
            super::end::same_running(here.logs@, marked.logs@, l as int);
        }
        let ghost noted = proceed@;
        let had = s1.grants.len();
        let (after, done, more) = ended(s1, l, proceed);
        proceed = more;
        proof {
            chain(start, here, noted, proceed@, after.grants@);
            assert forall|k: int| 0 <= k < after.grants@.len() implies start.grants@.contains(
                #[trigger] after.grants@[k],
            ) by {
                let j = choose|j: int| 0 <= j < here.grants@.len() && here.grants@[j] == after.grants@[k];
                assert(start.grants@.contains(here.grants@[j]));
            }
            assert(gone_quiet(start.logs@, log.owner));
            assert forall|k: int| 0 <= k < start.grants@.len() && !after.grants@.contains(
                #[trigger] start.grants@[k],
            ) implies super::may_drop(start, event, start.grants@[k]) by {
                if here.grants@.contains(start.grants@[k]) {
                    let j = choose|j: int|
                        0 <= j < here.grants@.len() && here.grants@[j] == start.grants@[k];
                    assert(!after.grants@.contains(marked.grants@[j]));
                }
            }
            assert forall|o: OwnerId| running(start.logs@, o) implies #[trigger] running(after.logs@, o) by {
                assert(running(here.logs@, o));
                assert(running(marked.logs@, o));
            }
            assert forall|o: OwnerId| running(start.logs@, o) implies #[trigger] has_owner(after.grants@, o) by {
                assert(running(here.logs@, o));
                assert(running(marked.logs@, o));
            }
            assert forall|k: int|
                0 <= k < after.logs@.len() && ((#[trigger] after.logs@[k]).lapsed || after.logs@[k].ending)
                    implies gone_quiet(start.logs@, after.logs@[k].owner) by {
                assert(marked.logs@.contains(after.logs@[k]));
                let j = choose|j: int| 0 <= j < marked.logs@.len() && marked.logs@[j] == after.logs@[k];
                if j != l {
                    assert(marked.logs@[j] == here.logs@[j]);
                }
            }
        }
        s = after;
        // Still running, or not yet durable: whoever asked comes again.
        if s.grants.len() >= had {
            let s = wait_for(s, who, &touched, now);
            let reply = if matches!(done, Reply::Flush { .. }) { done } else { Reply::Wait };
            return (s, Out { reply, proceed });
        }
    }
}


/// Recall everything `owner` holds.
pub(super) fn recall_all(grants: &Vec<Grant>, recalled: Vec<GrantId>, owner: OwnerId) -> (result: Vec<GrantId>)
    requires
        forall|i: int| 0 <= i < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[i]),
    ensures
        forall|i: int| 0 <= i < result@.len() ==> numbers(grants@, #[trigger] result@[i]),
{
    let mut recalled = recalled;
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[k]),
        decreases grants.len() - i,
    {
        if grants[i].owner.0 == owner.0 {
            recalled = recall_one(grants, recalled, i);
        }
        i += 1;
    }
    recalled
}

/// Events that only change who may be granted, and the platform's.
pub(super) fn platform(s: Server, event: Event, now: Millis) -> (result: (Server, Reply))
    requires
        inv(s),
        event is WillSleep || event is Woke || event is Gone || event is Tick,
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.0.logs == s.logs,
        result.1 is Done,
{
    let mut s = s;
    match event {
        Event::WillSleep { owner } => {
            s.sleeping = with(s.sleeping, owner);
            s.recalled = recall_all(&s.grants, s.recalled, owner);
        },
        Event::Woke { owner } => {
            s.sleeping = without(s.sleeping, owner);
        },
        Event::Gone { who } => {
            s.waiters = forget(s.waiters, who);
        },
        _ => {
            s.cooled = expire(s.cooled, now);
            s.waiters = gave_up(s.waiters, now);
        },
    }
    (s, Reply::Done)
}

}
