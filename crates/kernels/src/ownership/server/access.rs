//! Someone without a grant is about to touch what a holder has, and the
//! platform's news.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::cooling::{claimed, contended, taken};
use super::cooling::{cool, expire};
#[cfg(verus_keep_ghost)]
use super::end::chain;
use super::end::ended;
#[cfg(verus_keep_ghost)]
use super::lend::waited_on;
use super::list::{find_log, forget, gave_up, recall_one, served, waiting, woken_sleepers};
use super::log::put;
use super::overdue::{is_over, is_overdue, moved_on, waited};
use super::{Event, Grant, Log, Out, Reply, Server, Sleeper, Waiter};
#[cfg(verus_keep_ghost)]
use super::{
    MAX_COOLED, MAX_WAITERS, explained_at, fenced_out, gone_quiet, has_owner, in_the_way, inv,
    kept, late, numbers, row_over, running, sound, told,
};
#[cfg(verus_keep_ghost)]
use crate::ownership::NodeId;
use crate::ownership::{COOL_MS, GrantId, Millis, Node, OWN_COOL_MS, OwnerId, is_covered};

verus! {

/// How long what a take back contends stays so: `own`, for a request of the
/// grant's own holder, where no two are after one folder.
pub open spec fn cool_ms(own: bool) -> u64 {
    if own {
        OWN_COOL_MS
    } else {
        COOL_MS
    }
}

/// When what a take back at `now` contends has cooled.
pub open spec fn cooled_until(now: Millis, own: bool) -> int {
    if now.0 + cool_ms(own) > u64::MAX {
        u64::MAX as int
    } else {
        now.0 + cool_ms(own)
    }
}

/// Whether a REMOVE or RENAME claims what it takes the name of as moved, with
/// all below it. Only a folder has anything below it: claiming any other as
/// moved would put its own holder's grants in the way of a place not known.
pub fn moves_below(folder: bool) -> (moves: bool)
    ensures
        moves == folder,
{
    folder
}

/// The first grant in the way of any of `touched`.
fn blocker(grants: &Vec<Grant>, who: OwnerId, touched: &Vec<Node>, moves: bool, arrives: bool) -> (found: Option<
    usize,
>)
    ensures
        found matches Some(i) ==> i < grants@.len(),
        found is None ==> forall|i: int, t: int|
            0 <= i < grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
                arrives,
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
                    arrives,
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
                    0 <= u < t ==> !in_the_way(*grant, who, (#[trigger] touched@[u])@, moves, arrives),
            decreases touched.len() - t,
        {
            if ((grant.owner.0 != who.0 || arrives) && (touched[t].len() == 0 || is_covered(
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
                    0 <= u < t ==> !in_the_way(*grant, who, (#[trigger] touched@[u])@, false, false),
            decreases touched.len() - t,
        {
            if grant.owner.0 != who.0 && (touched[t].len() == 0 || is_covered(
                &grant.node,
                &touched[t],
            )) {
                assert(in_the_way(grants@[i as int], who, touched@[t as int]@, false, false));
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
fn wait_for(s: Server, who: OwnerId, touched: &Vec<Node>, moves: bool, now: Millis) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        result == (Server { waiters: result.waiters, ..s }),
        // Only what the access claims is waited for anew.
        forall|asker: OwnerId, node: Seq<NodeId>|
            #[trigger] waited_on(result.waiters@, asker, node) ==> waited_on(s.waiters@, asker, node)
                || taken(touched@, moves, node),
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
            inv(s),
            forall|asker: OwnerId, node: Seq<NodeId>|
                #[trigger] waited_on(s.waiters@, asker, node) ==> waited_on(
                    start.waiters@,
                    asker,
                    node,
                ) || taken(touched@, moves, node),
        decreases touched.len() - t,
    {
        let ghost before = s.waiters@;
        s.waiters = waiting(s.waiters, who, &touched[t], moves, until);
        assert forall|asker: OwnerId, node: Seq<NodeId>| #[trigger] waited_on(s.waiters@, asker, node)
            implies waited_on(start.waiters@, asker, node) || taken(touched@, moves, node) by {
            let w = choose|w: int|
                0 <= w < s.waiters@.len() && (#[trigger] s.waiters@[w]).who != asker && claimed(
                    s.waiters@[w].node@,
                    s.waiters@[w].moves,
                    node,
                );
            if before.contains(s.waiters@[w]) {
                let k = choose|k: int| 0 <= k < before.len() && before[k] == s.waiters@[w];
                assert(before[k].who != asker);
                assert(waited_on(before, asker, node));
            } else {
                assert(claimed(touched@[t as int]@, moves, node));
            }
        }
        t += 1;
    }
    s
}

/// Take back the grant at `i`: what is contended is what was touched.
fn recall(s: Server, i: usize, who: OwnerId, touched: &Vec<Node>, moves: bool, now: Millis) -> (result: Server)
    requires
        inv(s),
        i < s.grants@.len(),
    ensures
        inv(result),
        result == (Server { recalled: result.recalled, cooled: result.cooled, ..s }),
        forall|node: Seq<NodeId>, at: Millis|
            contended(s.cooled@, node, at) || (at.0 < cooled_until(now, s.grants@[i as int].owner == who) && taken(
                touched@,
                moves,
                node,
            )) ==> #[trigger] contended(result.cooled@, node, at),
        s.cooled@.len() + touched@.len() <= MAX_COOLED ==> forall|node: Seq<NodeId>, at: Millis|
            #[trigger] contended(result.cooled@, node, at) ==> contended(s.cooled@, node, at)
                || taken(touched@, moves, node),
{
    let ghost start = s;
    let mut s = s;
    let own = s.grants[i].owner.0 == who.0;
    let until = Millis(now.0.saturating_add(if own { OWN_COOL_MS } else { COOL_MS }));
    s.recalled = recall_one(&s.grants, s.recalled, i);
    let mut t: usize = 0;
    while t < touched.len()
        invariant
            t <= touched.len(),
            until.0 == cooled_until(now, start.grants@[i as int].owner == who),
            inv(s),
            s == (Server { recalled: s.recalled, cooled: s.cooled, ..start }),
            s.cooled@.len() <= start.cooled@.len() + t,
            forall|node: Seq<NodeId>, at: Millis|
                contended(start.cooled@, node, at) || (at.0 < until.0 && taken(
                    touched@.take(t as int),
                    moves,
                    node,
                )) ==> #[trigger] contended(s.cooled@, node, at),
            start.cooled@.len() + touched@.len() <= MAX_COOLED ==> forall|
                node: Seq<NodeId>,
                at: Millis,
            |
                #[trigger] contended(s.cooled@, node, at) ==> contended(start.cooled@, node, at)
                    || taken(touched@, moves, node),
        decreases touched.len() - t,
    {
        let ghost before = s.cooled@;
        s.cooled = cool(s.cooled, &touched[t], moves, until);
        assert forall|node: Seq<NodeId>, at: Millis|
            contended(start.cooled@, node, at) || (at.0 < until.0 && taken(
                touched@.take(t + 1),
                moves,
                node,
            )) implies #[trigger] contended(s.cooled@, node, at) by {
            if !contended(start.cooled@, node, at) {
                let k = choose|k: int|
                    0 <= k < t + 1 && claimed((#[trigger] touched@.take(t + 1)[k])@, moves, node);
                if k < t {
                    assert(touched@.take(t as int)[k] == touched@.take(t + 1)[k]);
                    assert(taken(touched@.take(t as int), moves, node));
                    assert(contended(before, node, at));
                } else {
                    assert(claimed(touched@[t as int]@, moves, node));
                }
            }
        }
        assert forall|node: Seq<NodeId>, at: Millis|
            start.cooled@.len() + touched@.len() <= MAX_COOLED && #[trigger] contended(
                s.cooled@,
                node,
                at,
            ) implies contended(start.cooled@, node, at) || taken(touched@, moves, node) by {
            if !contended(before, node, at) {
                assert(claimed(touched@[t as int]@, moves, node));
            }
        }
        t += 1;
    }
    assert(touched@.take(t as int) =~= touched@);
    s
}

/// Where the owner of the grant at `i` has its row, if that owner has been
/// overdue for a lease, or is somebody else than `who` and lapsed or ending.
fn quiet(s: &Server, i: usize, who: OwnerId, now: Millis) -> (found: Option<usize>)
    requires
        inv(*s),
        i < s.grants@.len(),
    ensures
        found matches Some(l) ==> l < s.logs@.len() && s.logs@[l as int].owner
            == s.grants@[i as int].owner && (row_over(s.logs@[l as int], now, s.lease) || (
        s.grants@[i as int].owner != who && (s.logs@[l as int].lapsed
            || s.logs@[l as int].ending))),
        // Nor does one overdue for a lease wait on itself.
        found is None ==> forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == s.grants@[i as int].owner
                ==> !row_over(s.logs@[k], now, s.lease),
{
    let owner = s.grants[i].owner;
    let l = find_log(&s.logs, owner)?;
    assert(sound(s.logs@[l as int]));
    assert forall|k: int|
        0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies k == l by {
        if k < l {
            assert(s.logs@[k].owner != s.logs@[l as int].owner);
        } else if k > l {
            assert(s.logs@[l as int].owner != s.logs@[k].owner);
        }
    }
    let other = owner.0 != who.0;
    if is_over(s.logs[l], now, s.lease) || (other && (s.logs[l].lapsed || s.logs[l].ending)) {
        Some(l)
    } else {
        None
    }
}

/// The owner of the grant at `i`, which `who` is about to be told to wait for,
/// is renewed no more if it has had its time, whether or not it is `who`.
#[allow(unused_variables)] // `who`: an owner is fenced whether or not it is the one asking.
fn fence(s: Server, i: usize, who: OwnerId, now: Millis) -> (result: Server)
    requires
        inv(s),
        i < s.grants@.len(),
    ensures
        inv(result),
        result == (Server { logs: result.logs, ..s }),
        result.logs@.len() == s.logs@.len(),
        // Only an overdue owner is fenced, and from now.
        forall|k: int|
            0 <= k < s.logs@.len() ==> #[trigger] result.logs@[k] == s.logs@[k] || (s.logs@[k].fenced
                is None && result.logs@[k] == (Log { fenced: Some(now), ..s.logs@[k] }) && late(
                s,
                s.logs@[k].owner,
                now,
            )),
        // And an overdue one is never passed over.
        forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == s.grants@[i as int].owner
                && super::grant_overdue(
                s,
                s.grants@[i as int],
                now,
            ) ==> result.logs@[k].fenced is Some,
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.logs@, o),
{
    let owner = s.grants[i].owner;
    let found = find_log(&s.logs, owner);
    let Some(l) = found else {
        return s;
    };
    let log = s.logs[l];
    assert(sound(s.logs@[l as int]));
    assert forall|k: int|
        0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies k == l by {
        if k < l {
            assert(s.logs@[k].owner != s.logs@[l as int].owner);
        } else if k > l {
            assert(s.logs@[l as int].owner != s.logs@[k].owner);
        }
    }
    if log.fenced.is_some() || !is_overdue(&s, s.grants[i].number, now) {
        return s;
    }
    assert(super::grant_overdue(s, s.grants@[i as int], now));
    assert(late(s, owner, now));
    let ghost before = s;
    let s = put(s, l, Log { fenced: Some(now), ..log });
    proof {
        super::end::same_running(before.logs@, s.logs@, l as int);
    }
    s
}

/// An access runs with no grant in its way. A lapsed owner in the way is over,
/// as is one overdue for a lease; any other is taken back.
#[verifier::loop_isolation(false)]
pub(super) fn access(
    s: Server,
    who: OwnerId,
    touched: Vec<Node>,
    moves: bool,
    arrives: bool,
    stale: bool,
    now: Millis,
) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        // What was read too long ago is read again before anything is decided.
        stale ==> result.0 == s && result.1.reply is Again && result.1.proceed@.len() == 0,
        !stale && !moves && !arrives && clear_of(s.grants@, s.waiters@, who, touched@) ==> result.0 == s
            && result.1.reply is Admit && result.1.proceed@.len() == 0,
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Admit || result.1.reply is Wait || result.1.reply is Flush
            || result.1.reply is Again,
        explained_at(s, Event::Access { who, touched, moves, arrives, stale }, now, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
        result.1.reply is Admit ==> forall|i: int, t: int|
            0 <= i < result.0.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] result.0.grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
                arrives,
            ),
        // Fails closed: nothing contended is forgotten.
        forall|node: Seq<NodeId>, at: Millis|
            contended(s.cooled@, node, at) ==> #[trigger] contended(result.0.cooled@, node, at),
        // With room, only what was touched is newly contended or waited for.
        s.cooled@.len() + touched@.len() <= MAX_COOLED ==> forall|node: Seq<NodeId>, at: Millis|
            #[trigger] contended(result.0.cooled@, node, at) ==> contended(s.cooled@, node, at)
                || taken(touched@, moves, node),
        forall|asker: OwnerId, node: Seq<NodeId>|
            #[trigger] waited_on(result.0.waiters@, asker, node) ==> waited_on(
                s.waiters@,
                asker,
                node,
            ) || taken(touched@, moves, node),
{
    let ghost start = s;
    let ghost event = Event::Access { who, touched, moves, arrives, stale };
    let mut s = s;
    let mut proceed = Vec::new();
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    if stale {
        return (s, Out { reply: Reply::Again, proceed });
    }
    if !moves && !arrives && clear(&s.grants, &s.waiters, who, &touched) {
        return (s, Out { reply: Reply::Admit, proceed });
    }
    loop
        invariant
            inv(s),
            !(!moves && !arrives && clear_of(start.grants@, start.waiters@, who, touched@)),
            s.last == start.last,
            s.waiters == start.waiters,
            s.cooled == start.cooled,
            s.lease == start.lease,
            event == (Event::Access { who, touched, moves, arrives, stale }),
            kept(s.grants@, start.grants@),
            explained_at(start, event, now, s.grants@),
            told(start, s.grants@, proceed@),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] running(s.logs@, o),
            forall|o: OwnerId| running(start.logs@, o) ==> #[trigger] has_owner(s.grants@, o),
            // Quiet now was quiet from the start.
            forall|k: int|
                0 <= k < s.logs@.len() && ((#[trigger] s.logs@[k]).lapsed || s.logs@[k].ending
                    || row_over(s.logs@[k], now, s.lease)) ==> gone_quiet(start.logs@, s.logs@[k].owner)
                    || fenced_out(start.logs@, s.logs@[k].owner, now, start.lease),
            forall|k: int|
                0 <= k < s.logs@.len() && row_over(#[trigger] s.logs@[k], now, s.lease)
                    ==> fenced_out(start.logs@, s.logs@[k].owner, now, start.lease),
        decreases s.grants@.len(),
    {
        let Some(i) = blocker(&s.grants, who, &touched, moves, arrives) else {
            let ghost before = s.waiters@;
            s.waiters = served(s.waiters, who, &touched);
            assert forall|asker: OwnerId, node: Seq<NodeId>| #[trigger] waited_on(s.waiters@, asker, node)
                implies waited_on(before, asker, node) by {
                let w = choose|w: int|
                    0 <= w < s.waiters@.len() && (#[trigger] s.waiters@[w]).who != asker && claimed(
                        s.waiters@[w].node@,
                        s.waiters@[w].moves,
                        node,
                    );
                let k = choose|k: int| 0 <= k < before.len() && before[k] == s.waiters@[w];
                assert(before[k].who != asker);
            }
            return (s, Out { reply: Reply::Admit, proceed });
        };
        let Some(l) = quiet(&s, i, who, now) else {
            let ghost here = s;
            let s = fence(s, i, who, now);
            assert forall|o: OwnerId| running(start.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
                assert(running(here.logs@, o));
            }
            let s = recall(s, i, who, &touched, moves, now);
            let number = s.grants[i].number;
            assert(super::numbers(s.grants@, number));
            let s = waited(s, number, now);
            let s = wait_for(s, who, &touched, moves, now);
            return (s, Out { reply: Reply::Wait, proceed });
        };
        let log = s.logs[l];
        assert(sound(s.logs@[l as int]));
        let ghost here = s;
        assert(gone_quiet(start.logs@, log.owner) || fenced_out(start.logs@, log.owner, now, start.lease));
        // Its own request ends an owner only once it is overdue for a lease.
        assert(log.owner != who || fenced_out(start.logs@, log.owner, now, start.lease));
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
            assert forall|k: int| 0 <= k < start.grants@.len() && !after.grants@.contains(
                #[trigger] start.grants@[k],
            ) implies super::may_drop_at(start, event, now, start.grants@[k]) by {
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
                0 <= k < after.logs@.len() && ((#[trigger] after.logs@[k]).lapsed || after.logs@[k].ending
                    || row_over(after.logs@[k], now, after.lease))
                    implies gone_quiet(start.logs@, after.logs@[k].owner) || fenced_out(
                start.logs@,
                after.logs@[k].owner,
                now,
                start.lease,
            ) by {
                assert(marked.logs@.contains(after.logs@[k]));
                let j = choose|j: int| 0 <= j < marked.logs@.len() && marked.logs@[j] == after.logs@[k];
                if j != l {
                    assert(marked.logs@[j] == here.logs@[j]);
                }
            }
            assert forall|k: int|
                0 <= k < after.logs@.len() && row_over(#[trigger] after.logs@[k], now, after.lease)
                    implies fenced_out(start.logs@, after.logs@[k].owner, now, start.lease) by {
                assert(marked.logs@.contains(after.logs@[k]));
                let j = choose|j: int| 0 <= j < marked.logs@.len() && marked.logs@[j] == after.logs@[k];
                if j != l {
                    assert(marked.logs@[j] == here.logs@[j]);
                } else {
                    assert(row_over(here.logs@[l as int], now, here.lease));
                }
            }
        }
        s = after;
        // Still running, or not yet durable: whoever asked comes again.
        if s.grants.len() >= had {
            let s = wait_for(s, who, &touched, moves, now);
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
        event is WillSleep || event is Woke || event is Gone || event is Tick
            || event is HandedOver,
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.0.logs == s.logs,
        result.1 is Done,
{
    let mut s = s;
    match event {
        Event::WillSleep { owner, boot } => {
            let mut sleeping = woken_sleepers(s.sleeping, owner, None);
            sleeping.push(Sleeper { owner, boot });
            s.sleeping = sleeping;
            s.recalled = recall_all(&s.grants, s.recalled, owner);
        },
        Event::Woke { owner } => {
            s.sleeping = woken_sleepers(s.sleeping, owner, None);
        },
        Event::HandedOver { owner } => {
            s = moved_on(s, owner, now);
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
