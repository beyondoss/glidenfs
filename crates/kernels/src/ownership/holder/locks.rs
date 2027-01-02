//! The locks a holder took alone, which only their grant protects while they
//! are listed, and the requests it has at the server.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::has_crossing;
use super::{Answer, Holder, Lock};
use crate::ownership::{CrossId, GrantId, LockId};

verus! {

/// Some local lock needs the grant `number`.
pub open spec fn binds(locks: Seq<Lock>, number: GrantId) -> bool {
    exists|i: int|
        0 <= i < locks.len() && ((#[trigger] locks[i]).number == number || locks[i].linked)
}

/// Whether a lock that is still local was taken under `number`, or on a file
/// that may also be named under it.
pub(super) fn locked(locks: &Vec<Lock>, number: GrantId) -> (result: bool)
    ensures
        result == binds(locks@, number),
{
    let mut i: usize = 0;
    while i < locks.len()
        invariant
            i <= locks.len(),
            forall|j: int|
                0 <= j < i ==> (#[trigger] locks@[j]).number != number && !locks@[j].linked,
        decreases locks.len() - i,
    {
        if locks[i].number.0 == number.0 || locks[i].linked {
            return true;
        }
        i += 1;
    }
    false
}

/// Where the lock named `id` is.
pub(super) fn lock_at(locks: &Vec<Lock>, id: LockId) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < locks@.len() && locks@[i as int].id == id,
{
    let mut i: usize = 0;
    while i < locks.len()
        decreases locks.len() - i,
    {
        if locks[i].id.0 == id.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Let go of a lock, or with `keeps` part of one. A listed one is let go here,
/// unless a grant is going back: then the server is being given it, and the
/// program waits.
pub(super) fn unlocked(h: Holder, id: LockId, keeps: bool, going_back: bool) -> (result: (Holder, Answer))
    requires
        super::inv(h),
    ensures
        result.0.carried == h.carried,
        result.0.keeps == h.keeps,
        result.0.losses == h.losses,
        super::inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        result.0.entries == h.entries,
        result.0.crossings == h.crossings,
        result.1 is Local || result.1 is Server || result.1 is Wait,
        result.1 is Wait || result.1 is Server || keeps ==> result.0 == h,
        going_back ==> !(result.1 is Local),
{
    match lock_at(&h.locks, id) {
        Some(i) => {
            if going_back {
                return (h, Answer::Wait);
            }
            let mut h = h;
            if !keeps {
                let _gone = h.locks.remove(i);
            }
            (h, Answer::Local)
        },
        None => (h, Answer::Server),
    }
}

/// The request is done: what it named is free again.
#[verifier::loop_isolation(false)]
pub(super) fn crossed(h: Holder, id: CrossId) -> (result: Holder)
    requires
        super::inv(h),
    ensures
        result.carried == h.carried,
        super::inv(result),
        result == (Holder { crossings: result.crossings, ..h }),
        !has_crossing(result.crossings@, id),
{
    let mut i: usize = 0;
    while i < h.crossings.len()
        invariant
            i <= h.crossings@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] h.crossings@[k]).id != id,
        decreases h.crossings@.len() - i,
    {
        if h.crossings[i].id.0 == id.0 {
            let ghost before = h.crossings@;
            let mut h = h;
            let _done = h.crossings.remove(i);
            assert forall|k: int| 0 <= k < h.crossings@.len() implies (#[trigger] h.crossings@[k]).id
                != id by {
                assert(h.crossings@[k] == before[if k < i { k } else { k + 1 }]);
                assert(before[i as int].id == id);
            }
            assert forall|a: int, b: int| 0 <= a < b < h.crossings@.len() implies (
            #[trigger] h.crossings@[a]).id != (#[trigger] h.crossings@[b]).id by {
                assert(h.crossings@[a] == before[if a < i { a } else { a + 1 }]);
                assert(h.crossings@[b] == before[if b < i { b } else { b + 1 }]);
            }
            return h;
        }
        i += 1;
    }
    h
}

/// A call of the request has run: its record stays, naming nothing.
#[verifier::loop_isolation(false)]
pub(super) fn ran(h: Holder, id: CrossId) -> (result: Holder)
    requires
        super::inv(h),
    ensures
        result.carried == h.carried,
        super::inv(result),
        result == (Holder { crossings: result.crossings, ..h }),
        super::ran_one(h.crossings@, result.crossings@, id),
{
    let ghost before = h.crossings@;
    let mut h = h;
    let mut i: usize = 0;
    while i < h.crossings.len()
        invariant
            i <= h.crossings@.len(),
            h.crossings@.len() == before.len(),
            forall|k: int| i <= k < before.len() ==> #[trigger] h.crossings@[k] == before[k],
            forall|k: int|
                0 <= k < i ==> (#[trigger] h.crossings@[k]).id == before[k].id && h.crossings@[k].upto
                    == before[k].upto && if before[k].id == id {
                    h.crossings@[k].names@.len() == 0
                } else {
                    h.crossings@[k].names == before[k].names
                },
        decreases h.crossings@.len() - i,
    {
        if h.crossings[i].id.0 == id.0 {
            let mut crossing = h.crossings.remove(i);
            crossing.names = Vec::new();
            h.crossings.insert(i, crossing);
        }
        i += 1;
    }
    assert forall|a: int, b: int| 0 <= a < b < h.crossings@.len() implies (
    #[trigger] h.crossings@[a]).id != (#[trigger] h.crossings@[b]).id by {
        assert(h.crossings@[a].id == before[a].id);
        assert(h.crossings@[b].id == before[b].id);
    }
    h
}

fn has(held: &Vec<CrossId>, id: CrossId) -> (result: bool)
    ensures
        result == held@.contains(id),
{
    let mut i: usize = 0;
    while i < held.len()
        invariant
            i <= held@.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] held@[k] != id,
        decreases held@.len() - i,
    {
        if held[i].0 == id.0 {
            return true;
        }
        i += 1;
    }
    false
}

/// A new worker has the requests in `held` and no other: the rest are over.
#[verifier::loop_isolation(false)]
pub(super) fn unanswered(h: Holder, held: Vec<CrossId>) -> (result: Holder)
    requires
        super::inv(h),
    ensures
        result.carried == h.carried,
        super::inv(result),
        result == (Holder { crossings: result.crossings, ..h }),
        forall|i: int|
            0 <= i < h.crossings@.len() && held@.contains((#[trigger] h.crossings@[i]).id)
                ==> result.crossings@.contains(h.crossings@[i]),
        forall|j: int|
            0 <= j < result.crossings@.len() ==> held@.contains(
                (#[trigger] result.crossings@[j]).id,
            ) && h.crossings@.contains(result.crossings@[j]),
{
    let ghost all = h.crossings@;
    let ghost start = h;
    let mut h = h;
    let mut i: usize = 0;
    while i < h.crossings.len()
        invariant
            super::inv(h),
            h == (Holder { crossings: h.crossings, ..start }),
            i <= h.crossings@.len(),
            forall|k: int| 0 <= k < i ==> held@.contains((#[trigger] h.crossings@[k]).id),
            forall|j: int|
                0 <= j < h.crossings@.len() ==> all.contains(#[trigger] h.crossings@[j]),
            forall|k: int|
                0 <= k < all.len() && held@.contains((#[trigger] all[k]).id)
                    ==> h.crossings@.contains(all[k]),
        decreases h.crossings@.len() - i,
    {
        if has(&held, h.crossings[i].id) {
            i += 1;
        } else {
            let ghost before = h.crossings@;
            let _done = h.crossings.remove(i);
            assert forall|j: int| 0 <= j < h.crossings@.len() implies all.contains(
                #[trigger] h.crossings@[j],
            ) by {
                assert(h.crossings@[j] == before[if j < i { j } else { j + 1 }]);
            }
            assert forall|k: int|
                0 <= k < all.len() && held@.contains((#[trigger] all[k]).id) implies h.crossings@.contains(
            all[k]) by {
                let p = choose|p: int| 0 <= p < before.len() && before[p] == all[k];
                assert(p != i);
                assert(h.crossings@[if p < i { p } else { p - 1 }] == all[k]);
            }
            assert forall|a: int, b: int| 0 <= a < b < h.crossings@.len() implies (
            #[trigger] h.crossings@[a]).id != (#[trigger] h.crossings@[b]).id by {
                assert(h.crossings@[a] == before[if a < i { a } else { a + 1 }]);
                assert(h.crossings@[b] == before[if b < i { b } else { b + 1 }]);
            }
        }
    }
    h
}

}
