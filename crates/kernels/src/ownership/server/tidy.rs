//! Forgetting what no live grant owns.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Grant, Server};
use crate::ownership::{GrantId, OwnerId};

verus! {

pub(super) fn has_number(grants: &Vec<Grant>, number: GrantId) -> (result: bool)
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
        if grants[i].number.0 == number.0 {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn owns(grants: &Vec<Grant>, owner: OwnerId) -> (result: bool)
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
        if grants[i].owner.0 == owner.0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Drop the recalls whose grant has gone.
fn drop_recalls(s: Server) -> (result: Server)
    ensures
        forall|k: int|
            0 <= k < result.recalled@.len() ==> super::numbers(s.grants@, #[trigger] result.recalled@[k]),
        result == (Server { recalled: result.recalled, ..s }),
{
    let mut s = s;
    let mut recalled: Vec<GrantId> = Vec::new();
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
    s
}

/// Drop the stalls of grants that have gone.
fn drop_stalls(s: Server) -> (result: Server)
    ensures
        forall|k: int|
            0 <= k < result.stalls@.len() ==> super::numbers(
                s.grants@,
                #[trigger] result.stalls@[k].number,
            ),
        forall|k: int|
            0 <= k < result.stalls@.len() ==> s.stalls@.contains(#[trigger] result.stalls@[k]),
        result == (Server { stalls: result.stalls, ..s }),
{
    let mut s = s;
    let mut stalls: Vec<super::Stall> = Vec::new();
    let mut i: usize = 0;
    while i < s.stalls.len()
        invariant
            i <= s.stalls.len(),
            forall|k: int|
                0 <= k < stalls@.len() ==> super::numbers(s.grants@, #[trigger] stalls@[k].number),
            forall|k: int| 0 <= k < stalls@.len() ==> s.stalls@.contains(#[trigger] stalls@[k]),
        decreases s.stalls.len() - i,
    {
        if has_number(&s.grants, s.stalls[i].number) {
            stalls.push(s.stalls[i]);
            assert(s.stalls@.contains(s.stalls@[i as int]));
        }
        i += 1;
    }
    s.stalls = stalls;
    s
}

/// Drop the logs of owners with no grant, and keep new logs from starting
/// below one of them.
#[verifier::rlimit(60)]
fn drop_logs(s: Server) -> (result: Server)
    requires
        super::positions(s.logs@),
        super::unique(s.logs@),
    ensures
        forall|i: int|
            0 <= i < result.logs@.len() ==> super::needed(s.grants@, #[trigger] result.logs@[i]),
        super::positions(result.logs@),
        super::unique(result.logs@),
        result == (Server { logs: result.logs, floor: result.floor, ..s }),
        forall|i: int| 0 <= i < result.logs@.len() ==> s.logs@.contains(#[trigger] result.logs@[i]),
        forall|i: int|
            0 <= i < s.logs@.len() && super::needed(s.grants@, #[trigger] s.logs@[i])
                ==> result.logs@.contains(s.logs@[i]),
        result.floor.0 >= s.floor.0,
        forall|i: int|
            0 <= i < s.logs@.len() ==> super::needed(s.grants@, #[trigger] s.logs@[i])
                || s.logs@[i].applied.0 <= result.floor.0,
{
    let ghost start = s;
    let mut s = s;
    let ghost all = s.logs@;
    let mut floor = s.floor;
    let mut i: usize = 0;
    // Where each row left was.
    let ghost mut from = Seq::new(all.len(), |k: int| k);
    assert forall|j: int| #![trigger all[j]] 0 <= j < all.len() implies exists|k: int|
        0 <= k < from.len() && #[trigger] from[k] == j by {
        assert(from[j] == j);
    }
    while i < s.logs.len()
        invariant
            i <= s.logs.len(),
            from.len() == s.logs@.len(),
            floor.0 >= s.floor.0,
            s.grants == start.grants,
            s.recalled == start.recalled,
            s.last == start.last,
            s.grace == start.grace,
            s.waiters == start.waiters,
            s.sleeping == start.sleeping,
            s.cooled == start.cooled,
            s.floor == start.floor,
            s.lease == start.lease,
            all == start.logs@,
            super::positions(all),
            super::unique(all),
            forall|k: int|
                0 <= k < from.len() ==> 0 <= #[trigger] from[k] < all.len() && s.logs@[k]
                    == all[from[k]],
            forall|a: int, b: int| 0 <= a < b < from.len() ==> #[trigger] from[a] < #[trigger] from[b],
            forall|k: int|
                0 <= k < i ==> super::needed(s.grants@, #[trigger] s.logs@[k]),
            forall|j: int|
                0 <= j < all.len() ==> super::needed(s.grants@, #[trigger] all[j])
                    || all[j].applied.0 <= floor.0 || exists|k: int|
                    i <= k < from.len() && #[trigger] from[k] == j,
            forall|j: int|
                0 <= j < all.len() && super::needed(s.grants@, #[trigger] all[j])
                    ==> exists|k: int| 0 <= k < from.len() && #[trigger] from[k] == j,
        decreases s.logs.len() - i,
    {
        let log = s.logs[i];
        if owns(&s.grants, log.owner) || log.started.0 == log.applied.0 && !(log.ending
            && log.durable.0 == log.applied.0) {
            i += 1;
        } else {
            if log.applied.0 > floor.0 {
                floor = log.applied;
            }
            let ghost old_from = from;
            let ghost old_logs = s.logs@;
            let _dropped = s.logs.remove(i);
            proof {
                from = old_from.remove(i as int);
                assert forall|k: int| 0 <= k < from.len() implies 0 <= #[trigger] from[k]
                    < all.len() && s.logs@[k] == all[from[k]] by {
                    let x = if k < i { k } else { k + 1 };
                    assert(from[k] == old_from[x]);
                    assert(s.logs@[k] == old_logs[x]);
                }
                assert forall|a: int, b: int| 0 <= a < b < from.len() implies #[trigger] from[a]
                    < #[trigger] from[b] by {
                    let x = if a < i { a } else { a + 1 };
                    let y = if b < i { b } else { b + 1 };
                    assert(from[a] == old_from[x] && from[b] == old_from[y]);
                }
                assert forall|j: int|
                    0 <= j < all.len() && super::needed(s.grants@, #[trigger] all[j])
                        implies exists|k: int| 0 <= k < from.len() && #[trigger] from[k] == j by {
                    let k = choose|k: int| 0 <= k < old_from.len() && #[trigger] old_from[k] == j;
                    assert(k != i);
                    let at = if k < i { k } else { k - 1 };
                    assert(from[at] == j);
                }
                assert forall|j: int|
                    0 <= j < all.len() implies super::needed(s.grants@, #[trigger] all[j])
                        || all[j].applied.0 <= floor.0 || exists|k: int|
                        i <= k < from.len() && #[trigger] from[k] == j by {
                    if !super::needed(s.grants@, all[j]) && !(all[j].applied.0 <= floor.0) {
                        let k = choose|k: int| i <= k < old_from.len() && #[trigger] old_from[k] == j;
                        assert(k != i);
                        assert(from[k - 1] == j);
                    }
                }
            }
        }
    }
    assert forall|k: int| 0 <= k < s.logs@.len() implies super::sound(#[trigger] s.logs@[k]) by {
        assert(s.logs@[k] == all[from[k]]);
    }
    assert forall|a: int, b: int| 0 <= a < b < s.logs@.len() implies (#[trigger] s.logs@[a]).owner
        != (#[trigger] s.logs@[b]).owner by {
        assert(from[a] < from[b]);
        assert(s.logs@[a] == all[from[a]] && s.logs@[b] == all[from[b]]);
    }
    assert forall|j: int| 0 <= j < all.len() implies super::needed(s.grants@, #[trigger] all[j])
        || all[j].applied.0 <= floor.0 by {}
    assert forall|k: int| 0 <= k < s.logs@.len() implies all.contains(#[trigger] s.logs@[k]) by {
        assert(all[from[k]] == s.logs@[k]);
    }
    assert forall|j: int|
        0 <= j < all.len() && super::needed(s.grants@, #[trigger] all[j]) implies s.logs@.contains(
        all[j],
    ) by {
        let k = choose|k: int| 0 <= k < from.len() && from[k] == j;
        assert(s.logs@[k] == all[j]);
    }
    s.floor = floor;
    s
}

/// Run after grants are dropped: drop the recalls and logs that went with
/// them, and keep new logs from starting below a dropped one.
pub(super) fn settle(s: Server) -> (result: Server)
    requires
        super::positions(s.logs@),
        super::unique(s.logs@),
    ensures
        super::tidy(result),
        super::positions(result.logs@),
        super::unique(result.logs@),
        result.grants == s.grants,
        result.last == s.last,
        result.grace == s.grace,
        result.waiters == s.waiters,
        result.sleeping == s.sleeping,
        result.cooled == s.cooled,
        result.lease == s.lease,
        forall|k: int|
            0 <= k < result.stalls@.len() ==> s.stalls@.contains(#[trigger] result.stalls@[k]),
        result.floor.0 >= s.floor.0,
        forall|i: int| 0 <= i < result.logs@.len() ==> s.logs@.contains(#[trigger] result.logs@[i]),
        forall|i: int|
            0 <= i < s.logs@.len() && super::needed(s.grants@, #[trigger] s.logs@[i])
                ==> result.logs@.contains(s.logs@[i]),
        forall|i: int|
            0 <= i < s.logs@.len() ==> super::needed(s.grants@, #[trigger] s.logs@[i])
                || s.logs@[i].applied.0 <= result.floor.0,
{
    drop_logs(drop_stalls(drop_recalls(s)))
}

}
