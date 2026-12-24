//! What another one contends: the place it touched, not the grant that was in
//! its way. For [`COOL_MS`] no folder that holds such a place is lent; what
//! lies beside and below it is. A move takes all below what it moves too. A
//! place that is not known may be anywhere.
//!
//! The list is bounded by [`MAX_COOLED`]. A full list drops nothing: the two
//! entries that lie closest become their common folder and all below it, which
//! contends everything they did and more.
//!
//! [`COOL_MS`]: crate::ownership::COOL_MS
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::lend::prefix;
use super::{Cooled, MAX_COOLED};
#[cfg(verus_keep_ghost)]
use crate::ownership::NodeId;
#[cfg(verus_keep_ghost)]
use crate::ownership::covers;
use crate::ownership::{Millis, Node, is_covered};

verus! {

/// Whether a claim on `place` contends `node`: `node` is the place or a folder
/// above it, or lies below it and all of it is claimed.
pub open spec fn claimed(place: Seq<NodeId>, whole: bool, node: Seq<NodeId>) -> bool {
    place.len() == 0 || covers(node, place) || (whole && covers(place, node))
}

pub open spec fn hit(cooled: Cooled, node: Seq<NodeId>, now: Millis) -> bool {
    now.0 < cooled.until.0 && claimed(cooled.node@, cooled.whole, node)
}

/// Whether contention over `node` is still recent.
pub open spec fn contended(cooled: Seq<Cooled>, node: Seq<NodeId>, now: Millis) -> bool {
    exists|i: int| 0 <= i < cooled.len() && hit(#[trigger] cooled[i], node, now)
}

/// Whether an access to `touched` contends `node`.
pub open spec fn taken(touched: Seq<Node>, moves: bool, node: Seq<NodeId>) -> bool {
    exists|t: int| 0 <= t < touched.len() && claimed((#[trigger] touched[t])@, moves, node)
}

pub fn claims(place: &Node, whole: bool, node: &Node) -> (result: bool)
    ensures
        result == claimed(place@, whole, node@),
{
    place.len() == 0 || is_covered(node, place) || (whole && is_covered(place, node))
}

pub(super) fn is_contended(cooled: &Vec<Cooled>, node: &Node, now: Millis) -> (result: bool)
    ensures
        result == contended(cooled@, node@, now),
{
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled.len(),
            forall|k: int| 0 <= k < i ==> !hit(#[trigger] cooled@[k], node@, now),
        decreases cooled.len() - i,
    {
        if now.0 < cooled[i].until.0 && claims(&cooled[i].node, cooled[i].whole, node) {
            return true;
        }
        i += 1;
    }
    false
}

/// What claims a place, claims no more than all of a folder above it.
proof fn widened(folder: Seq<NodeId>, place: Seq<NodeId>, whole: bool, node: Seq<NodeId>)
    requires
        covers(folder, place),
        claimed(place, whole, node),
    ensures
        claimed(folder, true, node),
{
    if place.len() > 0 {
        if covers(node, place) {
            if node.len() <= folder.len() {
                assert forall|i: int| 0 <= i < node.len() implies #[trigger] node[i] == folder[i] by {
                    assert(folder[i] == place[i]);
                }
            } else {
                assert forall|i: int| 0 <= i < folder.len() implies #[trigger] folder[i] == node[i] by {
                    assert(node[i] == place[i]);
                }
            }
        } else {
            assert forall|i: int| 0 <= i < folder.len() implies #[trigger] folder[i] == node[i] by {
                assert(place[i] == node[i]);
            }
        }
    }
}

/// The length of the folder both lie in.
fn shared(a: &Node, b: &Node) -> (result: usize)
    ensures
        result <= a@.len(),
        result <= b@.len(),
        a@.subrange(0, result as int) =~= b@.subrange(0, result as int),
{
    let mut n: usize = 0;
    while n < a.len() && n < b.len() && a[n].0 == b[n].0
        invariant
            n <= a@.len(),
            n <= b@.len(),
            forall|k: int| 0 <= k < n ==> #[trigger] a@[k] == b@[k],
        decreases a.len() - n,
    {
        n += 1;
    }
    n
}

/// The two entries that share the longest folder, and its length.
fn closest(cooled: &Vec<Cooled>) -> (result: (usize, usize, usize))
    requires
        cooled@.len() >= 2,
    ensures
        result.0 < result.1 < cooled@.len(),
        result.2 <= cooled@[result.0 as int].node@.len(),
        result.2 <= cooled@[result.1 as int].node@.len(),
        cooled@[result.0 as int].node@.subrange(0, result.2 as int)
            =~= cooled@[result.1 as int].node@.subrange(0, result.2 as int),
{
    let mut best = (0usize, 1usize, shared(&cooled[0].node, &cooled[1].node));
    let mut a: usize = 0;
    while a < cooled.len()
        invariant
            a <= cooled@.len(),
            best.0 < best.1 < cooled@.len(),
            best.2 <= cooled@[best.0 as int].node@.len(),
            best.2 <= cooled@[best.1 as int].node@.len(),
            cooled@[best.0 as int].node@.subrange(0, best.2 as int)
                =~= cooled@[best.1 as int].node@.subrange(0, best.2 as int),
        decreases cooled.len() - a,
    {
        let mut b: usize = a + 1;
        while b < cooled.len()
            invariant
                a < b,
                a < cooled@.len(),
                best.0 < best.1 < cooled@.len(),
                best.2 <= cooled@[best.0 as int].node@.len(),
                best.2 <= cooled@[best.1 as int].node@.len(),
                cooled@[best.0 as int].node@.subrange(0, best.2 as int)
                    =~= cooled@[best.1 as int].node@.subrange(0, best.2 as int),
            decreases cooled@.len() - b,
        {
            let n = shared(&cooled[a].node, &cooled[b].node);
            if n > best.2 {
                best = (a, b, n);
            }
            b += 1;
        }
        a += 1;
    }
    best
}

/// One entry fewer, and nothing that was contended is free.
fn merged(cooled: Vec<Cooled>) -> (result: Vec<Cooled>)
    requires
        cooled@.len() >= 2,
    ensures
        result@.len() == cooled@.len() - 1,
        forall|node: Seq<NodeId>, now: Millis|
            contended(cooled@, node, now) ==> #[trigger] contended(result@, node, now),
{
    let ghost all = cooled@;
    let mut cooled = cooled;
    let (a, b, len) = closest(&cooled);
    let node = prefix(&cooled[a].node, len);
    let until = if cooled[a].until.0 >= cooled[b].until.0 {
        cooled[a].until
    } else {
        cooled[b].until
    };
    let both = Cooled { node, whole: true, until };
    let ghost made = both;
    proof {
        assert forall|i: int| 0 <= i < made.node@.len() implies #[trigger] made.node@[i]
            == all[b as int].node@[i] by {
            assert(all[a as int].node@.subrange(0, len as int)[i] == all[b as int].node@.subrange(
                0,
                len as int,
            )[i]);
        }
        assert(covers(made.node@, all[a as int].node@));
        assert(covers(made.node@, all[b as int].node@));
    }
    cooled.set(a, both);
    let _dropped = cooled.remove(b);
    assert forall|n: Seq<NodeId>, now: Millis| contended(all, n, now) implies #[trigger] contended(
        cooled@,
        n,
        now,
    ) by {
        let k = choose|k: int| 0 <= k < all.len() && hit(#[trigger] all[k], n, now);
        if k == a || k == b {
            widened(made.node@, all[k].node@, all[k].whole, n);
            assert(hit(cooled@[a as int], n, now));
        } else {
            let at = if k < b { k } else { k - 1 };
            assert(cooled@[at] == all[k]);
            assert(hit(cooled@[at], n, now));
        }
    }
    cooled
}

/// `place` is contended until `until`.
pub(super) fn cool(cooled: Vec<Cooled>, place: &Node, whole: bool, until: Millis) -> (result: Vec<
    Cooled,
>)
    requires
        cooled@.len() <= MAX_COOLED,
    ensures
        result@.len() <= MAX_COOLED,
        result@.len() <= cooled@.len() + 1,
        // Fails closed: nothing contended is dropped, and `place` is.
        forall|node: Seq<NodeId>, now: Millis|
            contended(cooled@, node, now) || (now.0 < until.0 && claimed(place@, whole, node))
                ==> #[trigger] contended(result@, node, now),
        // With room, nothing else is.
        cooled@.len() < MAX_COOLED ==> forall|node: Seq<NodeId>, now: Millis|
            #[trigger] contended(result@, node, now) ==> contended(cooled@, node, now) || (now.0
                < until.0 && claimed(place@, whole, node)),
{
    let ghost all = cooled@;
    let mut cooled = cooled;
    // The latest end of an entry for the same claim.
    let mut last = until;
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled@.len() <= all.len(),
            last.0 >= until.0,
            forall|node: Seq<NodeId>, now: Millis|
                contended(all, node, now) ==> #[trigger] contended(cooled@, node, now) || (now.0
                    < last.0 && claimed(place@, whole, node)),
            forall|node: Seq<NodeId>, now: Millis|
                #[trigger] contended(cooled@, node, now) ==> contended(all, node, now),
            // A later end than asked is an entry's own.
            last == until || exists|j: int|
                0 <= j < all.len() && (#[trigger] all[j]).until == last && all[j].whole == whole
                    && all[j].node@ =~= place@,
            forall|k: int| 0 <= k < cooled@.len() ==> all.contains(#[trigger] cooled@[k]),
        decreases cooled.len() - i,
    {
        let same = cooled[i].whole == whole && is_covered(&cooled[i].node, place) && is_covered(
            place,
            &cooled[i].node,
        );
        if same {
            let ghost before = cooled@;
            let ghost old = cooled@[i as int];
            let ghost was = last;
            if cooled[i].until.0 > last.0 {
                last = cooled[i].until;
            }
            let _dropped = cooled.remove(i);
            proof {
                assert(old.node@ =~= place@);
                assert(all.contains(old));
                lemma_removed(all, before, i as int, place@, whole, was, last);
                if last != was {
                    let j = choose|j: int| 0 <= j < all.len() && all[j] == old;
                    assert(all[j].until == last);
                }
            }
        } else {
            i += 1;
        }
    }
    let ghost kept = cooled@;
    let made = Cooled { node: prefix(place, place.len()), whole, until: last };
    assert(made.node@ =~= place@);
    cooled.push(made);
    let ghost pushed = cooled@;
    proof {
        lemma_pushed(all, kept, made, place@, whole, until, last);
    }
    if cooled.len() > MAX_COOLED {
        cooled = merged(cooled);
    }
    cooled
}

/// Taking out an entry for the same claim, its end taken up by `last`, loses
/// nothing and adds nothing.
proof fn lemma_removed(
    all: Seq<Cooled>,
    before: Seq<Cooled>,
    i: int,
    place: Seq<NodeId>,
    whole: bool,
    was: Millis,
    last: Millis,
)
    requires
        0 <= i < before.len(),
        before[i].whole == whole,
        before[i].node@ =~= place,
        last.0 >= was.0,
        last.0 >= before[i].until.0,
        forall|node: Seq<NodeId>, now: Millis|
            contended(all, node, now) ==> #[trigger] contended(before, node, now) || (now.0 < was.0
                && claimed(place, whole, node)),
        forall|node: Seq<NodeId>, now: Millis|
            #[trigger] contended(before, node, now) ==> contended(all, node, now),
        forall|k: int| 0 <= k < before.len() ==> all.contains(#[trigger] before[k]),
    ensures
        forall|node: Seq<NodeId>, now: Millis|
            contended(all, node, now) ==> #[trigger] contended(before.remove(i), node, now) || (now.0
                < last.0 && claimed(place, whole, node)),
        forall|node: Seq<NodeId>, now: Millis|
            #[trigger] contended(before.remove(i), node, now) ==> contended(all, node, now),
        forall|k: int|
            0 <= k < before.remove(i).len() ==> all.contains(#[trigger] before.remove(i)[k]),
{
    let after = before.remove(i);
    assert forall|node: Seq<NodeId>, now: Millis| contended(all, node, now)
        implies #[trigger] contended(after, node, now) || (now.0 < last.0 && claimed(
        place,
        whole,
        node,
    )) by {
        if contended(before, node, now) {
            let k = choose|k: int| 0 <= k < before.len() && hit(#[trigger] before[k], node, now);
            if k != i {
                let at = if k < i { k } else { k - 1 };
                assert(after[at] == before[k]);
                assert(hit(after[at], node, now));
            }
        }
    }
    assert forall|node: Seq<NodeId>, now: Millis| #[trigger] contended(after, node, now)
        implies contended(all, node, now) by {
        let k = choose|k: int| 0 <= k < after.len() && hit(#[trigger] after[k], node, now);
        let was_at = if k < i { k } else { k + 1 };
        assert(after[k] == before[was_at]);
        assert(hit(before[was_at], node, now));
        assert(contended(before, node, now));
    }
    assert forall|k: int| 0 <= k < after.len() implies all.contains(#[trigger] after[k]) by {
        let was_at = if k < i { k } else { k + 1 };
        assert(after[k] == before[was_at]);
    }
}

/// Putting `made`, the claim with the latest end it had or was asked for, back
/// on what is left keeps all that was contended and adds only what was asked.
proof fn lemma_pushed(
    all: Seq<Cooled>,
    kept: Seq<Cooled>,
    made: Cooled,
    place: Seq<NodeId>,
    whole: bool,
    until: Millis,
    last: Millis,
)
    requires
        made.node@ =~= place,
        made.whole == whole,
        made.until == last,
        last.0 >= until.0,
        forall|node: Seq<NodeId>, now: Millis|
            contended(all, node, now) ==> #[trigger] contended(kept, node, now) || (now.0 < last.0
                && claimed(place, whole, node)),
        forall|node: Seq<NodeId>, now: Millis|
            #[trigger] contended(kept, node, now) ==> contended(all, node, now),
        last == until || exists|j: int|
            0 <= j < all.len() && (#[trigger] all[j]).until == last && all[j].whole == whole
                && all[j].node@ =~= place,
    ensures
        forall|node: Seq<NodeId>, now: Millis|
            contended(all, node, now) || (now.0 < until.0 && claimed(place, whole, node))
                ==> #[trigger] contended(kept.push(made), node, now),
        forall|node: Seq<NodeId>, now: Millis|
            #[trigger] contended(kept.push(made), node, now) ==> contended(all, node, now) || (now.0
                < until.0 && claimed(place, whole, node)),
{
    let pushed = kept.push(made);
    assert forall|node: Seq<NodeId>, now: Millis|
        now.0 < last.0 && now.0 >= until.0 && claimed(place, whole, node) implies #[trigger] contended(
        all,
        node,
        now,
    ) by {
        let j = choose|j: int|
            0 <= j < all.len() && (#[trigger] all[j]).until == last && all[j].whole == whole
                && all[j].node@ =~= place;
        assert(hit(all[j], node, now));
    }
    assert forall|node: Seq<NodeId>, now: Millis|
        contended(all, node, now) || (now.0 < until.0 && claimed(place, whole, node))
            implies #[trigger] contended(pushed, node, now) by {
        if contended(kept, node, now) {
            let k = choose|k: int| 0 <= k < kept.len() && hit(#[trigger] kept[k], node, now);
            assert(pushed[k] == kept[k]);
            assert(hit(pushed[k], node, now));
        } else {
            assert(hit(pushed[kept.len() as int], node, now));
        }
    }
    assert forall|node: Seq<NodeId>, now: Millis| #[trigger] contended(pushed, node, now)
        implies contended(all, node, now) || (now.0 < until.0 && claimed(place, whole, node)) by {
        let k = choose|k: int| 0 <= k < pushed.len() && hit(#[trigger] pushed[k], node, now);
        if k < kept.len() {
            assert(pushed[k] == kept[k]);
            assert(hit(kept[k], node, now));
            assert(contended(kept, node, now));
        }
    }
}

/// What has cooled goes.
pub(super) fn expire(cooled: Vec<Cooled>, now: Millis) -> (result: Vec<Cooled>)
    ensures
        result@.len() <= cooled@.len(),
{
    let ghost all = cooled@.len();
    let mut cooled = cooled;
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled@.len() <= all,
        decreases cooled.len() - i,
    {
        if cooled[i].until.0 <= now.0 {
            let _dropped = cooled.remove(i);
        } else {
            i += 1;
        }
    }
    cooled
}

}
