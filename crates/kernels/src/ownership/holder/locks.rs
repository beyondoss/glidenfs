//! The locks a holder took alone: while one is listed, only its grant protects
//! it.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Answer, Holder, Lock};

verus! {

/// Some local lock keeps the grant `number` from being given back.
pub open spec fn binds(locks: Seq<Lock>, number: u64) -> bool {
    exists|i: int|
        0 <= i < locks.len() && ((#[trigger] locks[i]).number == number || locks[i].linked)
}

/// Whether a lock that is still local was taken under `number`, or on a file
/// that may also be named under it.
pub(super) fn locked(locks: &Vec<Lock>, number: u64) -> (result: bool)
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
        if locks[i].number == number || locks[i].linked {
            return true;
        }
        i += 1;
    }
    false
}

/// Where the lock named `id` is.
pub(super) fn lock_at(locks: &Vec<Lock>, id: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < locks@.len() && locks@[i as int].id == id,
{
    let mut i: usize = 0;
    while i < locks.len()
        decreases locks.len() - i,
    {
        if locks[i].id == id {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The server has taken a listed lock. One no longer listed was let go
/// meanwhile.
pub(super) fn established(h: Holder, id: u64) -> (result: (Holder, Answer))
    requires
        super::inv(h),
    ensures
        super::inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        result.0.entries == h.entries,
        result.0.locks@.len() == h.locks@.len(),
        !(result.1 is Local),
{
    match lock_at(&h.locks, id) {
        Some(i) => {
            let mut h = h;
            let lock = h.locks[i];
            h.locks.set(i, Lock { taken: true, ..lock });
            (h, Answer::Done)
        },
        None => (h, Answer::Unlock { id }),
    }
}

/// The grant of a taken lock was live after the server took it: the server's
/// lock table protects it from here on.
pub(super) fn confirmed(h: Holder, id: u64) -> (result: Holder)
    requires
        super::inv(h),
    ensures
        super::inv(result),
        result.base == h.base,
        result.lost == h.lost,
        result.grants == h.grants,
        result.entries == h.entries,
{
    let found = lock_at(&h.locks, id);
    let mut h = h;
    let Some(i) = found else {
        return h;
    };
    if !h.lost && h.locks[i].taken {
        let _gone = h.locks.remove(i);
    }
    h
}

/// Let go of a listed lock. One that is not listed is at the server.
pub(super) fn unlocked(h: Holder, id: u64) -> (result: (Holder, Answer))
    requires
        super::inv(h),
    ensures
        super::inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        result.0.entries == h.entries,
        result.1 is Done || result.1 is Server || result.1 is Unlock,
        result.1 is Server ==> result.0 == h,
        !(result.1 is Server) ==> result.0.locks@.len() + 1 == h.locks@.len(),
{
    match lock_at(&h.locks, id) {
        Some(i) => {
            let mut h = h;
            let gone = h.locks.remove(i);
            let answer = if gone.taken { Answer::Unlock { id } } else { Answer::Done };
            (h, answer)
        },
        None => (h, Answer::Server),
    }
}

}
