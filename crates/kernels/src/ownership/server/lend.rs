//! Which folder is lent: the highest one on the chain a holder works in that
//! nobody else uses, waits for or contended lately.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::Cooled;
use super::Server;
#[cfg(verus_keep_ghost)]
use super::cooling::{claimed, contended, taken};
use super::cooling::{claims, is_contended};
#[cfg(verus_keep_ghost)]
use super::{Grant, Waiter};
#[cfg(verus_keep_ghost)]
use crate::ownership::NodeId;
use crate::ownership::{Millis, Node, OwnerId, is_covered, overlaps};

#[cfg(verus_keep_ghost)]
use crate::ownership::{covers, overlapping};

verus! {

/// Whether `node` may be lent to `who`: no grant and no running move at, above
/// or below it, nobody else using anything at or below it or anything whose
/// folder is not known, and nobody else waiting for, or recently contending, a
/// place that claims it (see [`claimed`](super::cooling::claimed)).
pub open spec fn free(
    grants: Seq<Grant>,
    busy: Seq<Node>,
    moving: Seq<Node>,
    waiters: Seq<Waiter>,
    cooled: Seq<Cooled>,
    who: OwnerId,
    node: Seq<NodeId>,
    now: Millis,
) -> bool {
    &&& forall|i: int| 0 <= i < grants.len() ==> !overlapping((#[trigger] grants[i]).node@, node)
    &&& forall|i: int|
        0 <= i < busy.len() ==> (#[trigger] busy[i])@.len() > 0 && !covers(node, busy[i]@)
    &&& forall|i: int| 0 <= i < moving.len() ==> !overlapping((#[trigger] moving[i])@, node)
    &&& forall|i: int|
        0 <= i < waiters.len() && (#[trigger] waiters[i]).who != who ==> !claimed(
            waiters[i].node@,
            waiters[i].moves,
            node,
        )
    &&& !contended(cooled, node, now)
}

/// Somebody else waits for a place that claims `node`.
pub open spec fn waited_on(waiters: Seq<Waiter>, who: OwnerId, node: Seq<NodeId>) -> bool {
    exists|i: int|
        0 <= i < waiters.len() && (#[trigger] waiters[i]).who != who && claimed(
            waiters[i].node@,
            waiters[i].moves,
            node,
        )
}

/// The liveness partner of the refusals: after a take back for `touched`, as
/// [`access`](super::step) leaves the table, a folder the access does not
/// claim and nobody else had any hand on is free once the grant is back.
pub proof fn rest_is_free(
    before: Server,
    after: Server,
    touched: Seq<Node>,
    moves: bool,
    grants: Seq<Grant>,
    busy: Seq<Node>,
    moving: Seq<Node>,
    who: OwnerId,
    node: Seq<NodeId>,
    now: Millis,
)
    requires
        contended(after.cooled@, node, now) ==> contended(before.cooled@, node, now) || taken(
            touched,
            moves,
            node,
        ),
        waited_on(after.waiters@, who, node) ==> waited_on(before.waiters@, who, node) || taken(
            touched,
            moves,
            node,
        ),
        !contended(before.cooled@, node, now),
        !waited_on(before.waiters@, who, node),
        !taken(touched, moves, node),
        forall|i: int| 0 <= i < grants.len() ==> !overlapping((#[trigger] grants[i]).node@, node),
        forall|i: int|
            0 <= i < busy.len() ==> (#[trigger] busy[i])@.len() > 0 && !covers(node, busy[i]@),
        forall|i: int| 0 <= i < moving.len() ==> !overlapping((#[trigger] moving[i])@, node),
    ensures
        free(grants, busy, moving, after.waiters@, after.cooled@, who, node, now),
{
    assert forall|i: int|
        0 <= i < after.waiters@.len() && (#[trigger] after.waiters@[i]).who != who implies !claimed(
        after.waiters@[i].node@,
        after.waiters@[i].moves,
        node,
    ) by {
        if claimed(after.waiters@[i].node@, after.waiters@[i].moves, node) {
            assert(waited_on(after.waiters@, who, node));
        }
    }
}

fn is_free(
    s: &Server,
    busy: &Vec<Node>,
    moving: &Vec<Node>,
    who: OwnerId,
    node: &Node,
    now: Millis,
) -> (result: bool)
    ensures
        result == free(s.grants@, busy@, moving@, s.waiters@, s.cooled@, who, node@, now),
{
    let mut i: usize = 0;
    while i < s.grants.len()
        invariant
            i <= s.grants.len(),
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] s.grants@[k]).node@, node@),
        decreases s.grants.len() - i,
    {
        if overlaps(&s.grants[i].node, node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < busy.len()
        invariant
            i <= busy.len(),
            forall|k: int|
                0 <= k < i ==> (#[trigger] busy@[k])@.len() > 0 && !covers(node@, busy@[k]@),
        decreases busy.len() - i,
    {
        if busy[i].len() == 0 || is_covered(node, &busy[i]) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < moving.len()
        invariant
            i <= moving.len(),
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] moving@[k])@, node@),
        decreases moving.len() - i,
    {
        if overlaps(&moving[i], node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < s.waiters.len()
        invariant
            i <= s.waiters.len(),
            forall|k: int|
                0 <= k < i && (#[trigger] s.waiters@[k]).who != who ==> !claimed(
                    s.waiters@[k].node@,
                    s.waiters@[k].moves,
                    node@,
                ),
        decreases s.waiters.len() - i,
    {
        if s.waiters[i].who.0 != who.0 && claims(&s.waiters[i].node, s.waiters[i].moves, node) {
            return false;
        }
        i += 1;
    }
    !is_contended(&s.cooled, node, now)
}

/// The first `depth` nodes of `chain`.
pub fn prefix(chain: &Node, depth: usize) -> (result: Node)
    requires
        depth <= chain@.len(),
    ensures
        result@ == chain@.subrange(0, depth as int),
{
    let mut node = Vec::new();
    let mut i: usize = 0;
    while i < depth
        invariant
            i <= depth <= chain@.len(),
            node@ == chain@.subrange(0, i as int),
        decreases depth - i,
    {
        node.push(chain[i]);
        i += 1;
        assert(node@ =~= chain@.subrange(0, i as int));
    }
    node
}

/// How much of `chain` to lend `who`: the shortest free start of it, that is
/// the highest free folder. None if even the folder itself is not free.
pub fn lend(
    s: &Server,
    busy: &Vec<Node>,
    moving: &Vec<Node>,
    who: OwnerId,
    chain: &Node,
    now: Millis,
) -> (result: Option<usize>)
    ensures
        result matches Some(d) ==> 1 <= d <= chain@.len() && free(
            s.grants@,
            busy@,
            moving@,
            s.waiters@,
            s.cooled@,
            who,
            chain@.subrange(0, d as int),
            now,
        ),
        forall|d: int|
            1 <= d <= chain@.len() && (result matches Some(found) ==> d < found) ==> !free(
                s.grants@,
                busy@,
                moving@,
                s.waiters@,
                s.cooled@,
                who,
                #[trigger] chain@.subrange(0, d),
                now,
            ),
{
    let mut depth: usize = 0;
    while depth < chain.len()
        invariant
            depth <= chain@.len(),
            forall|d: int|
                1 <= d <= depth ==> !free(
                    s.grants@,
                    busy@,
                    moving@,
                    s.waiters@,
                    s.cooled@,
                    who,
                    #[trigger] chain@.subrange(0, d),
                    now,
                ),
        decreases chain@.len() - depth,
    {
        depth += 1;
        let node = prefix(chain, depth);
        if is_free(s, busy, moving, who, &node, now) {
            return Some(depth);
        }
    }
    None
}

}
