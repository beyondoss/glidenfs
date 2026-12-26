//! The looks through a list of turns that [`super::Turns`] is made of.
#![allow(clippy::indexing_slicing, clippy::len_zero, clippy::ptr_arg)]
use alloc::vec::Vec;

use vstd::prelude::*;

use super::{HOLD_LEASES, Turn};
#[cfg(verus_keep_ghost)]
use super::{is_place, other_mask, owns_one, picked, recent, recent_mask, seats, spent};
use crate::ownership::{Millis, OwnerId, Principal};

verus! {

pub(super) fn is_spent(turn: Turn, now: Millis, lease: Millis) -> (result: bool)
    ensures
        result == spent(turn, now, lease),
{
    match turn.since {
        Some(since) => now.0 >= since.0 && (now.0 - since.0) / HOLD_LEASES >= lease.0,
        None => false,
    }
}

pub(super) fn is_recent(turn: Turn, now: Millis, lease: Millis) -> (yes: bool)
    ensures yes == recent(turn, now, lease),
{
    now.0.saturating_sub(turn.at.0) < lease.0
}

pub(super) fn has_owner(s: &Vec<Turn>, owner: OwnerId) -> (found: bool)
    ensures found == owns_one(s@, owner),
{
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] s@[j]).owner != owner,
        decreases s.len() - i,
    {
        if s[i].owner.0 == owner.0 {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn has_principal(s: &Vec<Turn>, principal: Principal) -> (found: bool)
    ensures found == seats(s@, principal),
{
    find_place(s, principal) < s.len()
}

pub(super) fn find_place(s: &Vec<Turn>, principal: Principal) -> (k: usize)
    ensures is_place(s@, principal, k as int),
{
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] s@[j]).principal != principal,
        decreases s.len() - i,
    {
        if s[i].principal.0 == principal.0 {
            return i;
        }
        i += 1;
    }
    i
}

pub(super) fn recents(s: &Vec<Turn>, now: Millis, lease: Millis) -> (mask: Vec<bool>)
    ensures mask@ == recent_mask(s@, now, lease),
{
    let mut mask: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            mask@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] mask@[j] == recent(s@[j], now, lease),
        decreases s.len() - i,
    {
        mask.push(is_recent(s[i], now, lease));
        i += 1;
    }
    assert(mask@ =~= recent_mask(s@, now, lease));
    mask
}

pub(super) fn others(s: &Vec<Turn>, owner: OwnerId) -> (mask: Vec<bool>)
    ensures mask@ == other_mask(s@, owner),
{
    let mut mask: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            mask@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] mask@[j] == (s@[j].owner != owner),
        decreases s.len() - i,
    {
        mask.push(s[i].owner.0 != owner.0);
        i += 1;
    }
    assert(mask@ =~= other_mask(s@, owner));
    mask
}

/// `marks`, with every holder the server is at work on.
pub(super) fn or_working(held: &Vec<Turn>, marks: &Vec<bool>) -> (mask: Vec<bool>)
    requires marks@.len() == held@.len(),
    ensures
        mask@.len() == held@.len(),
        forall|j: int|
            0 <= j < held@.len() ==> #[trigger] mask@[j] == (marks@[j] || held@[j].working),
{
    let mut mask: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < held.len()
        invariant
            i <= held.len(),
            marks@.len() == held@.len(),
            mask@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] mask@[j] == (marks@[j] || held@[j].working),
        decreases held.len() - i,
    {
        mask.push(marks[i] || held[i].working);
        i += 1;
    }
    mask
}

/// What `keep` says of each holder and each in line.
pub(super) fn verdicts<F: Fn(&OwnerId) -> bool>(held: &Vec<Turn>, line: &Vec<Turn>, keep: F) -> (marks: (
    Vec<bool>,
    Vec<bool>,
))
    requires forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
    ensures
        marks.0@.len() == held@.len(),
        marks.1@.len() == line@.len(),
        forall|j: int|
            0 <= j < held@.len() ==> call_ensures(keep, (&held@[j].owner,), #[trigger] marks.0@[j]),
        forall|j: int|
            0 <= j < line@.len() ==> call_ensures(keep, (&line@[j].owner,), #[trigger] marks.1@[j]),
{
    let mut first: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < held.len()
        invariant
            i <= held.len(),
            first@.len() == i,
            forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
            forall|j: int|
                0 <= j < i ==> call_ensures(keep, (&held@[j].owner,), #[trigger] first@[j]),
        decreases held.len() - i,
    {
        let owner = held[i].owner;
        assert(call_requires(keep, (&owner,)));
        first.push(keep(&owner));
        i += 1;
    }
    let mut second: Vec<bool> = Vec::new();
    let mut k: usize = 0;
    while k < line.len()
        invariant
            k <= line.len(),
            second@.len() == k,
            first@.len() == held@.len(),
            forall|j: int|
                0 <= j < held@.len() ==> call_ensures(keep, (&held@[j].owner,), #[trigger] first@[j]),
            forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
            forall|j: int|
                0 <= j < k ==> call_ensures(keep, (&line@[j].owner,), #[trigger] second@[j]),
        decreases line.len() - k,
    {
        let owner = line[k].owner;
        assert(call_requires(keep, (&owner,)));
        second.push(keep(&owner));
        k += 1;
    }
    (first, second)
}

/// The entries of `s` that `mask` marks.
pub(super) fn sieve(s: &Vec<Turn>, mask: &Vec<bool>) -> (kept: Vec<Turn>)
    requires mask@.len() == s@.len(),
    ensures kept@ == picked(s@, mask@),
{
    let mut kept: Vec<Turn> = Vec::new();
    let mut i: usize = 0;
    assert(s@.take(0) =~= Seq::<Turn>::empty());
    while i < s.len()
        invariant
            i <= s.len(),
            mask@.len() == s@.len(),
            kept@ == picked(s@.take(i as int), mask@),
        decreases s.len() - i,
    {
        proof {
            assert(s@.take(i + 1).drop_last() =~= s@.take(i as int));
            assert(s@.take(i + 1).last() == s@[i as int]);
            reveal_with_fuel(picked, 2);
        }
        if mask[i] {
            kept.push(s[i]);
        }
        i += 1;
    }
    assert(s@.take(s@.len() as int) =~= s@);
    kept
}

} // verus!
