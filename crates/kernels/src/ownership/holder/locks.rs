//! The locks a holder took alone, which only their grant protects while they
//! are listed, and the requests it has at the server.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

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
        super::inv(result),
        result == (Holder { crossings: result.crossings, ..h }),
{
    let mut i: usize = 0;
    while i < h.crossings.len()
        decreases h.crossings@.len() - i,
    {
        if h.crossings[i].id.0 == id.0 {
            let mut h = h;
            let _done = h.crossings.remove(i);
            return h;
        }
        i += 1;
    }
    h
}

}
