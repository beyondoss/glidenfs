//! Which folder is lent: the highest one on the chain a holder works in that
//! nobody else uses, waits for or contended lately.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Cooled, Grant, Waiter};
#[cfg(verus_keep_ghost)]
use crate::ownership::NodeId;
use crate::ownership::{Millis, Node, OwnerId, is_covered, overlaps};
#[cfg(verus_keep_ghost)]
use crate::ownership::{covers, overlapping};

verus! {

/// Whether `node` may be lent to `who`: no grant at, above or below it, nobody
/// else using anything at or below it, nobody else waiting for, and no recent
/// contention over, anything overlapping it.
pub open spec fn free(
    grants: Seq<Grant>,
    busy: Seq<Node>,
    waiters: Seq<Waiter>,
    cooled: Seq<Cooled>,
    who: OwnerId,
    node: Seq<NodeId>,
    now: Millis,
) -> bool {
    &&& forall|i: int| 0 <= i < grants.len() ==> !overlapping((#[trigger] grants[i]).node@, node)
    &&& forall|i: int| 0 <= i < busy.len() ==> !covers(node, (#[trigger] busy[i])@)
    &&& forall|i: int|
        0 <= i < waiters.len() && (#[trigger] waiters[i]).who != who ==> !overlapping(
            waiters[i].node@,
            node,
        )
    &&& forall|i: int|
        0 <= i < cooled.len() && now.0 < (#[trigger] cooled[i]).until.0 ==> !overlapping(
            cooled[i].node@,
            node,
        )
}

fn is_free(
    grants: &Vec<Grant>,
    busy: &Vec<Node>,
    waiters: &Vec<Waiter>,
    cooled: &Vec<Cooled>,
    who: OwnerId,
    node: &Node,
    now: Millis,
) -> (result: bool)
    ensures
        result == free(grants@, busy@, waiters@, cooled@, who, node@, now),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] grants@[k]).node@, node@),
        decreases grants.len() - i,
    {
        if overlaps(&grants[i].node, node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < busy.len()
        invariant
            i <= busy.len(),
            forall|k: int| 0 <= k < i ==> !covers(node@, (#[trigger] busy@[k])@),
        decreases busy.len() - i,
    {
        if is_covered(node, &busy[i]) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len(),
            forall|k: int|
                0 <= k < i && (#[trigger] waiters@[k]).who != who ==> !overlapping(
                    waiters@[k].node@,
                    node@,
                ),
        decreases waiters.len() - i,
    {
        if waiters[i].who.0 != who.0 && overlaps(&waiters[i].node, node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled.len(),
            forall|k: int|
                0 <= k < i && now.0 < (#[trigger] cooled@[k]).until.0 ==> !overlapping(
                    cooled@[k].node@,
                    node@,
                ),
        decreases cooled.len() - i,
    {
        if now.0 < cooled[i].until.0 && overlaps(&cooled[i].node, node) {
            return false;
        }
        i += 1;
    }
    true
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
    grants: &Vec<Grant>,
    busy: &Vec<Node>,
    waiters: &Vec<Waiter>,
    cooled: &Vec<Cooled>,
    who: OwnerId,
    chain: &Node,
    now: Millis,
) -> (result: Option<usize>)
    ensures
        result matches Some(d) ==> 1 <= d <= chain@.len() && free(
            grants@,
            busy@,
            waiters@,
            cooled@,
            who,
            chain@.subrange(0, d as int),
            now,
        ),
        forall|d: int|
            1 <= d <= chain@.len() && (result matches Some(found) ==> d < found) ==> !free(
                grants@,
                busy@,
                waiters@,
                cooled@,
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
                    grants@,
                    busy@,
                    waiters@,
                    cooled@,
                    who,
                    #[trigger] chain@.subrange(0, d),
                    now,
                ),
        decreases chain@.len() - depth,
    {
        depth += 1;
        let node = prefix(chain, depth);
        if is_free(grants, busy, waiters, cooled, who, &node, now) {
            return Some(depth);
        }
    }
    None
}

}
