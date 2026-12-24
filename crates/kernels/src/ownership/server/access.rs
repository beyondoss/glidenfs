//! Someone without a grant is about to touch what a holder has, and the
//! platform's news.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::MAX_WAITERS;
use super::list::{cool, expire, forget, gave_up, served, waiting, with, without};
use super::{Event, Grant, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{in_the_way, inv, numbers};
use crate::ownership::{COOL_MS, LEASE_MS, Node, is_covered};

verus! {

/// The first grant in the way of any of `touched`.
fn blocker(grants: &Vec<Grant>, who: u64, touched: &Vec<Node>, moves: bool) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len(),
        found is None ==> forall|i: int, t: int|
            0 <= i < grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            ),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int, t: int|
                0 <= k < i && 0 <= t < touched@.len() ==> !in_the_way(
                    #[trigger] grants@[k],
                    who,
                    (#[trigger] touched@[t])@,
                    moves,
                ),
        decreases grants.len() - i,
    {
        let grant = &grants[i];
        let mut t: usize = 0;
        while t < touched.len()
            invariant
                i < grants.len(),
                *grant == grants@[i as int],
                t <= touched.len(),
                forall|u: int|
                    0 <= u < t ==> !in_the_way(*grant, who, (#[trigger] touched@[u])@, moves),
            decreases touched.len() - t,
        {
            if (grant.owner != who && is_covered(&grant.node, &touched[t])) || (moves && is_covered(
                &touched[t],
                &grant.node,
            )) {
                return Some(i);
            }
            t += 1;
        }
        i += 1;
    }
    None
}

pub(super) fn access(s: Server, who: u64, touched: Vec<Node>, moves: bool, now: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.0.logs == s.logs,
        result.1 is Admit || result.1 is Wait,
        result.1 is Admit ==> forall|i: int, t: int|
            0 <= i < s.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] s.grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            ),
{
    let mut s = s;
    let found = blocker(&s.grants, who, &touched, moves);
    let i = match found {
        None => {
            s.waiters = served(s.waiters, who, &touched);
            return (s, Reply::Admit);
        },
        Some(i) => i,
    };
    let number = s.grants[i].number;
    let until = now.saturating_add(COOL_MS);
    s.cooled = cool(s.cooled, &s.grants[i].node, until);
    let ghost listed = s.recalled@;
    s.recalled = with(s.recalled, number);
    assert forall|k: int| 0 <= k < s.recalled@.len() implies numbers(s.grants@, #[trigger] s.recalled@[k]) by {
        if s.recalled@[k] == number {
            assert(s.grants@[i as int].number == number);
        } else {
            let j = choose|j: int| 0 <= j < listed.len() && listed[j] == s.recalled@[k];
            assert(numbers(s.grants@, listed[j]));
        }
    }
    let ghost recalled = s.recalled;
    let ghost grants = s.grants;
    let ghost logs = s.logs;
    let ghost last = s.last;
    let mut t: usize = 0;
    while t < touched.len()
        invariant
            t <= touched.len(),
            s.grants == grants,
            s.logs == logs,
            s.last == last,
            s.recalled == recalled,
            s.waiters@.len() <= MAX_WAITERS,
        decreases touched.len() - t,
    {
        s.waiters = waiting(s.waiters, who, &touched[t], now.saturating_add(LEASE_MS));
        t += 1;
    }
    (s, Reply::Wait)
}

/// Recall everything `owner` holds.
fn recall_all(grants: &Vec<Grant>, recalled: Vec<u64>, owner: u64) -> (result: Vec<u64>)
    requires
        forall|i: int| 0 <= i < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[i]),
    ensures
        forall|i: int| 0 <= i < result@.len() ==> numbers(grants@, #[trigger] result@[i]),
{
    let mut recalled = recalled;
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[k]),
        decreases grants.len() - i,
    {
        if grants[i].owner == owner {
            let ghost listed = recalled@;
            let number = grants[i].number;
            recalled = with(recalled, number);
            assert forall|k: int| 0 <= k < recalled@.len() implies numbers(grants@, #[trigger] recalled@[k]) by {
                if recalled@[k] == number {
                    assert(grants@[i as int].number == number);
                } else {
                    let j = choose|j: int| 0 <= j < listed.len() && listed[j] == recalled@[k];
                    assert(numbers(grants@, listed[j]));
                }
            }
        }
        i += 1;
    }
    recalled
}

/// Events that only change who may be granted, and the platform's.
pub(super) fn platform(s: Server, event: Event, now: u64) -> (result: (Server, Reply))
    requires
        inv(s),
        event is WillSleep || event is Woke || event is Gone || event is GraceOver || event is Tick,
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.0.logs == s.logs,
        result.1 is Done,
{
    let mut s = s;
    match event {
        Event::WillSleep { owner } => {
            let owner = owner.0;
            s.sleeping = with(s.sleeping, owner);
            s.recalled = recall_all(&s.grants, s.recalled, owner);
        },
        Event::Woke { owner } => {
            let owner = owner.0;
            s.sleeping = without(s.sleeping, owner);
        },
        Event::Gone { who } => {
            let who = who.0;
            s.waiters = forget(s.waiters, who);
        },
        Event::GraceOver => {
            s.grace = false;
        },
        _ => {
            s.cooled = expire(s.cooled, now);
            s.waiters = gave_up(s.waiters, now);
        },
    }
    (s, Reply::Done)
}
}
