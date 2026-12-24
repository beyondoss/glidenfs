//! Holding, refreshing and giving up grants.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    reason = "Verus proves every index in bounds and reads `len` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::call::held;
#[cfg(verus_keep_ghost)]
use super::inv;
#[cfg(verus_keep_ghost)]
use super::locks::binds;
use super::locks::locked;
use super::log::{numbered_in, unsent};
use super::{Held, Holder, Node, Tell};

verus! {

/// Two thirds of the lease after `sent`: the server takes it as ended no
/// sooner than a whole lease after that.
pub open spec fn trusted(sent: u64, lease: u64) -> int {
    sent + lease / 3 * 2
}

/// Answer alone until two thirds of a lease after a request sent at `sent`.
fn extend(h: Holder, sent: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result == (Holder { until: result.until, ..h }),
        result.until == h.until || result.until <= trusted(sent, h.lease),
{
    let mut h = h;
    let third = h.lease / 3;
    let until = sent.saturating_add(third).saturating_add(third);
    if h.until < until {
        h.until = until;
    }
    h
}

/// The server says where it expects this holder's log: one with an empty log
/// takes up there, because the server forgets an owner that holds nothing.
pub(super) fn granted(h: Holder, number: u64, node: Node, upto: u64, sent: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == if number > h.seen && !h.lost && !h.rejoining && h.entries@.len() == 0 && upto
            > h.base {
            upto
        } else {
            h.base
        },
        result.entries == h.entries,
        result.locks == h.locks,
        result.lost == h.lost,
{
    if number <= h.seen {
        return h;
    }
    let mut h = h;
    h.seen = number;
    if h.lost || h.rejoining {
        return h;
    }
    if h.entries.len() == 0 && upto > h.base {
        h.base = upto;
        h.applied = upto;
        h.written = upto;
    }
    h.grants.push(Held { number, node, returning: false });
    extend(h, sent)
}

pub(super) fn renewed(h: Holder, sent: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.lost == h.lost,
{
    extend(h, sent)
}

/// Keep nothing that lets this holder answer alone. Unsent changes and local
/// locks are lost, and the holder says so from then on: a program must not
/// keep writing under a lock someone else may now be given.
pub(super) fn refused(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.grants@.len() == 0,
        result.locks == h.locks,
        result.lost == (h.lost || h.entries@.len() > 0 || h.locks@.len() > 0),
{
    let mut h = h;
    if h.entries.len() > 0 || h.locks.len() > 0 {
        h.lost = true;
    }
    h.grants = Vec::new();
    h.until = 0;
    h
}

/// Whether the holder still has something under `number`.
pub(super) fn knows(h: &Holder, number: u64) -> bool {
    held(&h.grants, number).is_some() || numbered_in(&h.entries, number)
}

/// A number the holder does not have is given back at once, and remembered so
/// that its late grant is ignored; unless the log still has changes under it,
/// kept from before the guest booted again.
pub(super) fn recall(h: Holder, number: u64) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.lost == h.lost,
        result.1 is Release ==> h.lost || forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked,
{
    let mut h = h;
    match held(&h.grants, number) {
        Some(i) => {
            let mut grant = h.grants.remove(i);
            grant.returning = true;
            h.grants.insert(i, grant);
            (h, Tell::Done)
        },
        None => {
            if !h.lost && unsent(&h.entries, number) {
                return (h, Tell::Done);
            }
            if h.seen < number {
                h.seen = number;
            }
            (h, Tell::Release { number })
        },
    }
}

pub(super) fn give_back(h: Holder, number: u64) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.lost == h.lost,
        result.1 is Release ==> !binds(h.locks@, number) && forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked,
{
    let Some(i) = held(&h.grants, number) else {
        return (h, Tell::Done);
    };
    if !h.grants[i].returning || unsent(&h.entries, number) || locked(&h.locks, number) {
        return (h, Tell::Done);
    }
    let mut h = h;
    let _given = h.grants.remove(i);
    (h, Tell::Release { number })
}

}
