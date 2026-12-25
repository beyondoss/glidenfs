//! Holding, refreshing and giving up grants.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    reason = "Verus proves every index in bounds and reads `len` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::Room;
use super::call::held;
#[cfg(verus_keep_ghost)]
use super::call::runs_under;
use super::call::under;
#[cfg(verus_keep_ghost)]
use super::due::{Due, grant_due};
#[cfg(verus_keep_ghost)]
use super::inv;
#[cfg(verus_keep_ghost)]
use super::locks::binds;
use super::locks::locked;
use super::log::{numbered_in, unsent};
use super::lose;
use super::{Cause, Held, Holder, Node, Tell};
use crate::ownership::{GrantId, Millis, Position};

verus! {

/// Two thirds of the lease after `sent`: the server takes it as ended no
/// sooner than a whole lease after that.
pub open spec fn trusted(sent: Millis, lease: Millis) -> int {
    sent.0 + lease.0 / 3 * 2
}

/// Answer alone until two thirds of a lease after a request sent at `sent`.
fn extend(h: Holder, sent: Millis) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.losses == h.losses,
        inv(result),
        result == (Holder { until: result.until, ..h }),
        result.until == h.until || result.until.0 <= trusted(sent, h.lease),
{
    let mut h = h;
    let third = h.lease.0 / 3;
    let until = sent.0.saturating_add(third).saturating_add(third);
    if h.until.0 < until {
        h.until = Millis(until);
    }
    h
}

/// The server says where it expects this holder's log: one with an empty log
/// takes up there, because the server forgets an owner that holds nothing.
pub(super) fn granted(
    h: Holder,
    number: GrantId,
    node: Node,
    upto: Position,
    sent: Millis,
    room: Room,
) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.losses == h.losses,
        inv(result),
        result.base == if number.0 > h.seen.0 && !h.lost && !h.rejoining && h.entries@.len() == 0
            && upto.0 > h.base.0 {
            upto
        } else {
            h.base
        },
        result.entries == h.entries,
        result.locks == h.locks,
        result.crossings == h.crossings,
        result.lost == h.lost,
{
    if number.0 <= h.seen.0 {
        return h;
    }
    let mut h = h;
    h.seen = number;
    if h.lost || h.rejoining {
        return h;
    }
    if h.entries.len() == 0 && upto.0 > h.base.0 {
        h.base = upto;
        h.applied = upto;
        h.written = upto;
    }
    h.grants.push(Held { number, node, recalled: None, adopted: false, room, opens: 0 });
    extend(h, sent)
}

pub(super) fn renewed(h: Holder, sent: Millis) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.crossings == h.crossings,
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
        result.crossings == h.crossings,
        result.lost == (h.lost || h.entries@.len() > 0 || h.locks@.len() > 0),
        result.losses >= h.losses,
        !h.lost && result.lost && h.losses < u64::MAX ==> result.losses > h.losses,
{
    let mut h = h;
    h.grants = Vec::new();
    h.until = Millis(0);
    if h.entries.len() > 0 || h.locks.len() > 0 {
        h = lose(h);
    }
    h
}

/// Whether the holder still has something under `number`.
pub(super) fn knows(h: &Holder, number: GrantId) -> bool {
    held(&h.grants, number).is_some() || numbered_in(&h.entries, number)
}

/// A number the holder does not have is given back at once, and remembered so
/// that its late grant is ignored; unless the log still has changes under it,
/// kept from before the guest booted again.
pub(super) fn recall(h: Holder, number: GrantId, cause: Cause, now: Millis) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.losses == h.losses,
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.crossings == h.crossings,
        result.0.lost == h.lost,
        result.1 is Release ==> h.lost || forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked,
{
    let mut h = h;
    match held(&h.grants, number) {
        Some(i) => {
            // Asked again, the time it was first asked holds.
            if h.grants[i].recalled.is_none() {
                let mut grant = h.grants.remove(i);
                grant.recalled = Some(now);
                h.grants.insert(i, grant);
                h.given = h.given.count(cause);
            }
            (h, Tell::Done)
        },
        None => {
            if !h.lost && unsent(&h.entries, number) {
                return (h, Tell::Done);
            }
            if h.seen.0 < number.0 {
                h.seen = number;
            }
            (h, Tell::Release { number })
        },
    }
}

/// The server has the opens and locks: the listed ones are its own now.
pub(super) fn adopted(h: Holder, number: GrantId) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.crossings == h.crossings,
        result.lost == h.lost,
{
    let Some(i) = held(&h.grants, number) else {
        return h;
    };
    if h.lost || h.grants[i].recalled.is_none() || unsent(&h.entries, number) {
        return h;
    }
    let mut h = h;
    let mut grant = h.grants.remove(i);
    grant.adopted = true;
    h.grants.insert(i, grant);
    let ghost start = h;
    let mut k: usize = 0;
    while k < h.locks.len()
        invariant
            inv(h),
            h == (Holder { locks: h.locks, ..start }),
            k <= h.locks.len(),
        decreases h.locks.len() - k,
    {
        if h.locks[k].number.0 == number.0 || h.locks[k].linked {
            let _theirs = h.locks.remove(k);
        } else {
            k += 1;
        }
    }
    h
}

pub(super) fn give_back(h: Holder, number: GrantId, now: Millis) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.losses == h.losses,
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.crossings == h.crossings,
        result.0.lost == h.lost,
        // Nothing the server is running is under it.
        result.1 is Release ==> exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && !runs_under(
                h.crossings@,
                h.grants@[i].node@,
            ),
        result.1 is Release ==> !binds(h.locks@, number) && (forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked) && exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number
                && h.grants@[i].adopted && (h.grants@[i].recalled matches Some(at) && at.0 + h.lend.0
                <= now.0),
        // What `due` lists is taken: the link never asks in vain, again and again.
        forall|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && (forall|k: int|
                0 <= k < i ==> (#[trigger] h.grants@[k]).number != number) && grant_due(
                h,
                h.grants@[i],
                now.0 as int,
            ).len() == 1 && grant_due(h, h.grants@[i], now.0 as int)[0] == (Due::GiveBack { number })
                ==> result.1 is Release,
{
    let Some(i) = held(&h.grants, number) else {
        return (h, Tell::Done);
    };
    let Some(at) = h.grants[i].recalled else {
        return (h, Tell::Done);
    };
    // A request the server is running under it: one told to wait is said
    // `Crossed` at once, so only a running one is here.
    if under(&h.crossings, &h.grants[i].node) {
        return (h, Tell::Done);
    }
    if !h.grants[i].adopted || unsent(&h.entries, number) || locked(&h.locks, number) || h.lend.0
        > now.0 || at.0 > now.0 - h.lend.0 {
        return (h, Tell::Done);
    }
    assert(h.grants@[i as int].number == number);
    let mut h = h;
    let _given = h.grants.remove(i);
    (h, Tell::Release { number })
}

}
