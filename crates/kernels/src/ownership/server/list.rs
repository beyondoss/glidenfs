//! The table's lists.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Cooled, Grant, Log, MAX_WAITERS, Node, Waiter};
#[cfg(verus_keep_ghost)]
use super::{disjoint, has_owner, kept, numbered, numbers};
use crate::ownership::is_covered;

verus! {

/// Removing a grant leaves the rest disjoint.
pub(super) proof fn removal(grants: Seq<Grant>, i: int)
    requires
        0 <= i < grants.len(),
        disjoint(grants),
    ensures
        disjoint(grants.remove(i)),
        forall|last: u64| numbered(grants, last) ==> #[trigger] numbered(grants.remove(i), last),
        kept(grants.remove(i), grants),
{
    let rest = grants.remove(i);
    assert forall|k: int| 0 <= k < rest.len() implies grants.contains(#[trigger] rest[k]) by {
        if k < i {
            assert(rest[k] == grants[k]);
        } else {
            assert(rest[k] == grants[k + 1]);
        }
    }
    assert forall|a: int, b: int| 0 <= a < b < rest.len() implies !crate::ownership::overlapping(
        (#[trigger] rest[a]).node@,
        (#[trigger] rest[b]).node@,
    ) && rest[a].number != rest[b].number by {
        let x = if a < i { a } else { a + 1 };
        let y = if b < i { b } else { b + 1 };
        assert(rest[a] == grants[x]);
        assert(rest[b] == grants[y]);
    }
    assert forall|last: u64| numbered(grants, last) implies #[trigger] numbered(rest, last) by {
        assert forall|k: int| 0 <= k < rest.len() implies (#[trigger] rest[k]).number <= last by {
            let x = if k < i { k } else { k + 1 };
            assert(rest[k] == grants[x]);
        }
    }
}

/// A new grant takes no row's grant away.
pub(super) proof fn pushed(grants: Seq<Grant>, made: Grant)
    ensures
        forall|n: u64| numbers(grants, n) ==> #[trigger] numbers(grants.push(made), n),
        forall|o: u64| has_owner(grants, o) ==> #[trigger] has_owner(grants.push(made), o),
{
    let more = grants.push(made);
    assert forall|n: u64| numbers(grants, n) implies #[trigger] numbers(more, n) by {
        let i = choose|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == n;
        assert(more[i] == grants[i]);
    }
    assert forall|o: u64| has_owner(grants, o) implies #[trigger] has_owner(more, o) by {
        let i = choose|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).owner == o;
        assert(more[i] == grants[i]);
    }
}

/// Drop every grant of `owner`.
pub(super) fn end_owner(grants: Vec<Grant>, owner: u64) -> (rest: Vec<Grant>)
    requires
        disjoint(grants@),
    ensures
        disjoint(rest@),
        forall|last: u64| numbered(grants@, last) ==> #[trigger] numbered(rest@, last),
        kept(rest@, grants@),
        forall|i: int| 0 <= i < rest@.len() ==> (#[trigger] rest@[i]).owner != owner,
        forall|o: u64| o != owner && has_owner(grants@, o) ==> #[trigger] has_owner(rest@, o),
{
    let ghost before = grants@;
    let mut rest = grants;
    let mut i: usize = 0;
    while i < rest.len()
        invariant
            i <= rest.len(),
            disjoint(rest@),
            forall|last: u64| numbered(before, last) ==> #[trigger] numbered(rest@, last),
            kept(rest@, before),
            forall|k: int| 0 <= k < i ==> (#[trigger] rest@[k]).owner != owner,
            forall|o: u64| o != owner && has_owner(before, o) ==> #[trigger] has_owner(rest@, o),
        decreases rest.len() - i,
    {
        if rest[i].owner == owner {
            let ghost old_rest = rest@;
            proof {
                removal(old_rest, i as int);
            }
            let _dropped = rest.remove(i);
            assert forall|o: u64| o != owner && has_owner(before, o) implies #[trigger] has_owner(
                rest@,
                o,
            ) by {
                assert(has_owner(old_rest, o));
                let k = choose|k: int| 0 <= k < old_rest.len() && (#[trigger] old_rest[k]).owner == o;
                assert(k != i);
                let at = if k < i { k } else { k - 1 };
                assert(rest@[at] == old_rest[k]);
            }
            assert(kept(rest@, before)) by {
                assert forall|k: int| 0 <= k < rest@.len() implies before.contains(
                    #[trigger] rest@[k],
                ) by {
                    assert(old_rest.contains(rest@[k]));
                }
            }
            assert forall|k: int| 0 <= k < i implies (#[trigger] rest@[k]).owner != owner by {
                assert(rest@[k] == old_rest[k]);
            }
        } else {
            i += 1;
        }
    }
    rest
}

pub(super) fn listed(list: &Vec<u64>, value: u64) -> (result: bool)
    ensures
        result == list@.contains(value),
{
    let mut i: usize = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] list@[k] != value,
        decreases list.len() - i,
    {
        if list[i] == value {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn with(list: Vec<u64>, value: u64) -> (result: Vec<u64>)
    ensures
        forall|k: int|
            0 <= k < result@.len() ==> list@.contains(#[trigger] result@[k]) || result@[k] == value,
{
    let ghost before = list@;
    let mut list = list;
    assert forall|k: int| 0 <= k < list@.len() implies before.contains(#[trigger] list@[k]) by {
        assert(before[k] == list@[k]);
    }
    if !listed(&list, value) {
        list.push(value);
    }
    list
}

pub(super) fn without(list: Vec<u64>, value: u64) -> Vec<u64> {
    let mut list = list;
    let mut i: usize = 0;
    while i < list.len()
        invariant
            i <= list.len(),
        decreases list.len() - i,
    {
        if list[i] == value {
            let _dropped = list.remove(i);
        } else {
            i += 1;
        }
    }
    list
}

pub(super) fn find_grant(grants: &Vec<Grant>, owner: u64, number: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len() && grants@[i as int].owner == owner
            && grants@[i as int].number == number,
        found is None ==> forall|i: int|
            0 <= i < grants@.len() ==> !((#[trigger] grants@[i]).owner == owner
                && grants@[i].number == number),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int|
                0 <= k < i ==> !((#[trigger] grants@[k]).owner == owner && grants@[k].number
                    == number),
        decreases grants.len() - i,
    {
        if grants[i].owner == owner && grants[i].number == number {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(super) fn find_log(logs: &Vec<Log>, owner: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < logs@.len() && logs@[i as int].owner == owner,
        found is None ==> forall|i: int| 0 <= i < logs@.len() ==> (#[trigger] logs@[i]).owner != owner,
{
    let mut i: usize = 0;
    while i < logs.len()
        invariant
            i <= logs.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] logs@[k]).owner != owner,
        decreases logs.len() - i,
    {
        if logs[i].owner == owner {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// `who` was let at `touched`: what it waited for there is served. Its other
/// requests keep their place.
pub(super) fn served(waiters: Vec<Waiter>, who: u64, touched: &Vec<Node>) -> (result: Vec<Waiter>)
    ensures
        result@.len() <= waiters@.len(),
{
    let ghost all = waiters@.len();
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all,
        decreases waiters.len() - i,
    {
        if waiters[i].who == who && among(&waiters[i].node, touched) {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters
}

fn among(node: &Node, list: &Vec<Node>) -> bool {
    let mut i: usize = 0;
    while i < list.len()
        decreases list.len() - i,
    {
        if is_covered(&list[i], node) && is_covered(node, &list[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// `who` is gone.
pub(super) fn forget(waiters: Vec<Waiter>, who: u64) -> (result: Vec<Waiter>)
    ensures
        result@.len() <= waiters@.len(),

{
    let ghost all = waiters@.len();
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all,
        decreases waiters.len() - i,
    {
        if waiters[i].who == who {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters
}

/// `who` asked for `node` again. A full table records nobody new: they are
/// told to wait all the same, and ask again.
pub(super) fn waiting(waiters: Vec<Waiter>, who: u64, node: &Node, until: u64) -> (result: Vec<Waiter>)
    requires
        waiters@.len() <= MAX_WAITERS,
    ensures
        result@.len() <= MAX_WAITERS,
{
    let ghost all = waiters@.len();
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all <= MAX_WAITERS,
        decreases waiters.len() - i,
    {
        if waiters[i].who == who && is_covered(&waiters[i].node, node) && is_covered(
            node,
            &waiters[i].node,
        ) {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    if waiters.len() < MAX_WAITERS {
        waiters.push(Waiter { who, node: node.clone(), until });
    }
    waiters
}

/// Waiters that have stopped asking go.
pub(super) fn gave_up(waiters: Vec<Waiter>, now: u64) -> (result: Vec<Waiter>)
    ensures
        result@.len() <= waiters@.len(),

{
    let ghost all = waiters@.len();
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all,
        decreases waiters.len() - i,
    {
        if waiters[i].until <= now {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters
}

pub(super) fn cool(cooled: Vec<Cooled>, node: &Node, until: u64) -> Vec<Cooled> {
    let mut cooled = cooled;
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled.len(),
        decreases cooled.len() - i,
    {
        if is_covered(&cooled[i].node, node) && is_covered(node, &cooled[i].node) {
            let _dropped = cooled.remove(i);
        } else {
            i += 1;
        }
    }
    cooled.push(Cooled { node: node.clone(), until });
    cooled
}

pub(super) fn expire(cooled: Vec<Cooled>, now: u64) -> Vec<Cooled> {
    let mut cooled = cooled;
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled.len(),
        decreases cooled.len() - i,
    {
        if cooled[i].until <= now {
            let _dropped = cooled.remove(i);
        } else {
            i += 1;
        }
    }
    cooled
}

}
