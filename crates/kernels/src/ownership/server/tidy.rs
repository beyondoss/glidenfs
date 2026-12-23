//! Forgetting what no live grant owns.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Grant, Log, Server};

verus! {

pub(super) fn has_number(grants: &Vec<Grant>, number: u64) -> (result: bool)
    ensures
        result == super::numbers(grants@, number),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] grants@[k]).number != number,
        decreases grants.len() - i,
    {
        if grants[i].number == number {
            return true;
        }
        i += 1;
    }
    false
}

fn owns(grants: &Vec<Grant>, owner: u64) -> (result: bool)
    ensures
        result == super::has_owner(grants@, owner),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] grants@[k]).owner != owner,
        decreases grants.len() - i,
    {
        if grants[i].owner == owner {
            return true;
        }
        i += 1;
    }
    false
}

/// Run after grants are dropped: drop the recalls and logs that went with
/// them, and keep new logs from starting below a dropped one.
pub(super) fn settle(s: Server) -> (result: Server)
    requires
        forall|i: int| 0 <= i < s.logs@.len() ==> (#[trigger] s.logs@[i]).durable <= s.logs@[i].applied,
    ensures
        super::tidy(result),
        forall|i: int|
            0 <= i < result.logs@.len() ==> (#[trigger] result.logs@[i]).durable
                <= result.logs@[i].applied,
        result.grants == s.grants,
        result.last == s.last,
        result.grace == s.grace,
        result.waiters == s.waiters,
        result.sleeping == s.sleeping,
        result.cooled == s.cooled,
        result.floor >= s.floor,
        forall|i: int|
            0 <= i < s.logs@.len() ==> super::has_owner(s.grants@, (#[trigger] s.logs@[i]).owner)
                || s.logs@[i].applied <= result.floor,
{
    let mut s = s;
    let mut recalled: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < s.recalled.len()
        invariant
            i <= s.recalled.len(),
            forall|k: int| 0 <= k < recalled@.len() ==> super::numbers(s.grants@, #[trigger] recalled@[k]),
        decreases s.recalled.len() - i,
    {
        if has_number(&s.grants, s.recalled[i]) {
            recalled.push(s.recalled[i]);
        }
        i += 1;
    }
    s.recalled = recalled;
    let mut logs: Vec<Log> = Vec::new();
    let mut floor = s.floor;
    let mut i: usize = 0;
    while i < s.logs.len()
        invariant
            i <= s.logs.len(),
            floor >= s.floor,
            forall|k: int| 0 <= k < s.logs@.len() ==> (#[trigger] s.logs@[k]).durable <= s.logs@[k].applied,
            forall|k: int| 0 <= k < logs@.len() ==> super::has_owner(s.grants@, (#[trigger] logs@[k]).owner),
            forall|k: int| 0 <= k < logs@.len() ==> (#[trigger] logs@[k]).durable <= logs@[k].applied,
            forall|k: int|
                0 <= k < i ==> super::has_owner(s.grants@, (#[trigger] s.logs@[k]).owner) || s.logs@[k].applied
                    <= floor,
        decreases s.logs.len() - i,
    {
        let log = s.logs[i];
        if owns(&s.grants, log.owner) {
            logs.push(log);
        } else if log.applied > floor {
            floor = log.applied;
        }
        i += 1;
    }
    s.logs = logs;
    s.floor = floor;
    s
}

}
