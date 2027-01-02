//! The places a grant has for opens, and whether a folder may be asked for.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::Held;
use super::call::held;
#[cfg(verus_keep_ghost)]
use super::inv;
use super::{Holder, Node};
use crate::ownership::{GrantId, is_covered, overlaps};
#[cfg(verus_keep_ghost)]
use crate::ownership::{NodeId, covers, overlapping};

verus! {

/// How many of `open` were taken under `number`.
pub open spec fn held_under(open: Seq<GrantId>, number: GrantId) -> nat
    decreases open.len(),
{
    if open.len() == 0 {
        0
    } else {
        held_under(open.drop_last(), number) + if open.last() == number {
            1nat
        } else {
            0nat
        }
    }
}

/// One open under `number` is closed.
pub(super) fn closed(h: Holder, number: GrantId) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        inv(result),
        result == (Holder { grants: result.grants, ..h }),
        super::same_held(result.grants@, h.grants@),
        result == h || exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number
                && h.grants@[i].opens > 0 && result.grants@ == h.grants@.update(
                i,
                Held { opens: (h.grants@[i].opens - 1) as u64, ..h.grants@[i] },
            ),
{
    let Some(i) = held(&h.grants, number) else {
        return h;
    };
    if h.grants[i].opens == 0 {
        return h;
    }
    let ghost before = h.grants@;
    let mut h = h;
    let mut grant = h.grants.remove(i);
    grant.opens -= 1;
    h.grants.insert(i, grant);
    assert(h.grants@ =~= before.update(i as int, grant));
    h
}

fn count(open: &Vec<GrantId>, number: GrantId) -> (result: u64)
    ensures
        result == held_under(open@, number),
{
    let mut n: u64 = 0;
    let mut k: usize = 0;
    while k < open.len()
        invariant
            k <= open.len(),
            n <= k,
            n == held_under(open@.take(k as int), number),
        decreases open.len() - k,
    {
        assert(open@.take(k + 1).drop_last() =~= open@.take(k as int));
        if open[k].0 == number.0 {
            n += 1;
        }
        k += 1;
    }
    assert(open@.take(k as int) =~= open@);
    n
}

/// Count the places again from the opens kept: what a worker's death between
/// an open and its count left wrong is put right.
pub(super) fn recounted(h: Holder, open: Vec<GrantId>) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        inv(result),
        result == (Holder { grants: result.grants, ..h }),
        super::same_held(result.grants@, h.grants@),
        result.grants@.len() == h.grants@.len(),
        forall|i: int|
            0 <= i < h.grants@.len() ==> (#[trigger] result.grants@[i]).opens == held_under(
                open@,
                h.grants@[i].number,
            ),
{
    let ghost start = h;
    let mut h = h;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            inv(h),
            h == (Holder { grants: h.grants, ..start }),
            h.grants@.len() == start.grants@.len(),
            super::same_held(h.grants@, start.grants@),
            forall|k: int| i <= k < h.grants@.len() ==> #[trigger] h.grants@[k] == start.grants@[k],
            forall|k: int|
                0 <= k < i ==> (#[trigger] h.grants@[k]).opens == held_under(
                    open@,
                    start.grants@[k].number,
                ),
        decreases h.grants.len() - i,
    {
        let ghost before = h.grants@;
        let mut grant = h.grants.remove(i);
        assert(grant == start.grants@[i as int]);
        grant.opens = count(&open, grant.number);
        h.grants.insert(i, grant);
        assert(h.grants@ =~= before.update(i as int, grant));
        i += 1;
    }
    h
}

/// Whether the folder `node` may be asked for: nothing is lost, no grant held
/// overlaps it, and no request of the holder's own at the server is about
/// anything at or below it.
pub open spec fn askable(h: Holder, node: Seq<NodeId>) -> bool {
    &&& !h.lost
    &&& forall|i: int|
        0 <= i < h.grants@.len() ==> !overlapping((#[trigger] h.grants@[i]).node@, node)
    &&& forall|i: int, x: int|
        0 <= i < h.crossings@.len() && 0 <= x < h.crossings@[i].names@.len() ==> !covers(
            node,
            (#[trigger] h.crossings@[i].names@[x])@,
        )
}

pub fn may_ask(h: &Holder, node: &Node) -> (result: bool)
    ensures
        result == askable(*h, node@),
{
    if h.lost {
        return false;
    }
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] h.grants@[k]).node@, node@),
        decreases h.grants.len() - i,
    {
        if overlaps(&h.grants[i].node, node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < h.crossings.len()
        invariant
            !h.lost,
            i <= h.crossings.len(),
            forall|k: int| 0 <= k < h.grants@.len() ==> !overlapping((#[trigger] h.grants@[k]).node@, node@),
            forall|k: int, x: int|
                0 <= k < i && 0 <= x < h.crossings@[k].names@.len() ==> !covers(
                    node@,
                    (#[trigger] h.crossings@[k].names@[x])@,
                ),
        decreases h.crossings.len() - i,
    {
        let names = &h.crossings[i].names;
        let mut x: usize = 0;
        while x < names.len()
            invariant
                i < h.crossings.len(),
                names@ == h.crossings@[i as int].names@,
                x <= names.len(),
                forall|y: int| 0 <= y < x ==> !covers(node@, (#[trigger] names@[y])@),
            decreases names.len() - x,
        {
            if is_covered(node, &names[x]) {
                assert(covers(node@, h.crossings@[i as int].names@[x as int]@));
                return false;
            }
            x += 1;
        }
        i += 1;
    }
    true
}

}
