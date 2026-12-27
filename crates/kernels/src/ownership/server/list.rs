//! The table's lists.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::asleep;
use super::lend::prefix;
#[cfg(verus_keep_ghost)]
use super::overdue::holds;
use super::{Grant, Log, MAX_WAITERS, Sleeper, Waiter};
#[cfg(verus_keep_ghost)]
use super::{disjoint, folders, has_owner, holding, kept, numbered, numbers};
#[cfg(verus_keep_ghost)]
use crate::ownership::Principal;
#[cfg(verus_keep_ghost)]
use crate::ownership::overlapping;
use crate::ownership::{Boot, GrantId, Millis, Node, OwnerId, is_covered, overlaps};

verus! {

/// The chains of the first grants are no longer than those of all.
pub(super) proof fn no_more(grants: Seq<Grant>, n: int)
    requires
        0 <= n <= grants.len(),
    ensures
        folders(grants.take(n)) <= folders(grants),
    decreases grants.len() - n,
{
    if n < grants.len() {
        no_more(grants, n + 1);
        assert(grants.take(n + 1).drop_last() =~= grants.take(n));
    } else {
        assert(grants.take(n) =~= grants);
    }
}

/// A grant gone takes its chain's folders with it.
proof fn fewer(grants: Seq<Grant>, i: int)
    requires
        0 <= i < grants.len(),
    ensures
        folders(grants.remove(i)) == folders(grants) - grants[i].node@.len(),
    decreases grants.len(),
{
    if i == grants.len() - 1 {
        assert(grants.remove(i) =~= grants.drop_last());
    } else {
        fewer(grants.drop_last(), i);
        assert(grants.remove(i).drop_last() =~= grants.drop_last().remove(i));
        assert(grants.remove(i).last() == grants.last());
    }
}

/// Removing a grant leaves the rest disjoint.
pub(super) proof fn removal(grants: Seq<Grant>, i: int)
    requires
        0 <= i < grants.len(),
        disjoint(grants),
    ensures
        disjoint(grants.remove(i)),
        forall|last: GrantId| numbered(grants, last) ==> #[trigger] numbered(grants.remove(i), last),
        kept(grants.remove(i), grants),
        folders(grants.remove(i)) <= folders(grants),
{
    let rest = grants.remove(i);
    fewer(grants, i);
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
    assert forall|last: GrantId| numbered(grants, last) implies #[trigger] numbered(rest, last) by {
        assert forall|k: int| 0 <= k < rest.len() implies (#[trigger] rest[k]).number.0 <= last.0 by {
            let x = if k < i { k } else { k + 1 };
            assert(rest[k] == grants[x]);
        }
    }
}

/// Taking the grant at `j` out takes one from its client's count, and from no
/// other's.
proof fn holding_remove(grants: Seq<Grant>, j: int, client: Principal)
    requires
        0 <= j < grants.len(),
    ensures
        holding(grants, client) == holding(grants.remove(j), client) + if grants[j].principal
            == client {
            1int
        } else {
            0int
        },
    decreases grants.len(),
{
    if j == grants.len() - 1 {
        assert(grants.remove(j) =~= grants.drop_last());
    } else {
        holding_remove(grants.drop_last(), j, client);
        assert(grants.remove(j).drop_last() =~= grants.drop_last().remove(j));
        assert(grants.remove(j).last() == grants.last());
    }
}

/// Grants of different numbers, all of them among `old`, are no more of any
/// client's than `old` has.
pub(super) proof fn holding_kept(new: Seq<Grant>, old: Seq<Grant>, client: Principal)
    requires
        kept(new, old),
        forall|a: int, b: int|
            0 <= a < b < new.len() ==> (#[trigger] new[a]).number != (#[trigger] new[b]).number,
    ensures
        0 <= holding(new, client) <= holding(old, client),
    decreases new.len(),
{
    if new.len() == 0 {
        holding_counts(old, client);
    } else {
        let last = new.len() - 1;
        let rest = new.drop_last();
        assert(old.contains(new[last]));
        let j = choose|j: int| 0 <= j < old.len() && old[j] == new[last];
        let others = old.remove(j);
        assert forall|i: int| 0 <= i < rest.len() implies others.contains(#[trigger] rest[i]) by {
            assert(rest[i] == new[i]);
            assert(old.contains(new[i]));
            assert(new[i].number != new[last].number);
            let k = choose|k: int| 0 <= k < old.len() && old[k] == new[i];
            if k < j {
                assert(others[k] == old[k]);
            } else {
                assert(others[k - 1] == old[k]);
            }
        }
        assert forall|a: int, b: int| 0 <= a < b < rest.len() implies (#[trigger] rest[a]).number
            != (#[trigger] rest[b]).number by {
            assert(rest[a] == new[a]);
            assert(rest[b] == new[b]);
        }
        holding_kept(rest, others, client);
        holding_remove(old, j, client);
    }
}

proof fn holding_counts(grants: Seq<Grant>, client: Principal)
    ensures
        0 <= holding(grants, client),
    decreases grants.len(),
{
    if grants.len() > 0 {
        holding_counts(grants.drop_last(), client);
    }
}

/// A new grant takes no row's grant away.
pub(super) proof fn pushed(grants: Seq<Grant>, made: Grant)
    ensures
        forall|n: GrantId| numbers(grants, n) ==> #[trigger] numbers(grants.push(made), n),
        forall|o: OwnerId| has_owner(grants, o) ==> #[trigger] has_owner(grants.push(made), o),
{
    let more = grants.push(made);
    assert forall|n: GrantId| numbers(grants, n) implies #[trigger] numbers(more, n) by {
        let i = choose|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == n;
        assert(more[i] == grants[i]);
    }
    assert forall|o: OwnerId| has_owner(grants, o) implies #[trigger] has_owner(more, o) by {
        let i = choose|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).owner == o;
        assert(more[i] == grants[i]);
    }
}

pub(super) fn listed(list: &Vec<OwnerId>, value: OwnerId) -> (result: bool)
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
        if list[i].0 == value.0 {
            return true;
        }
        i += 1;
    }
    false
}

/// `list` with `value` in it once.
pub(super) fn with(list: Vec<OwnerId>, value: OwnerId) -> (result: Vec<OwnerId>)
    ensures
        result@.contains(value),
        forall|o: OwnerId| list@.contains(o) ==> #[trigger] result@.contains(o),
{
    let ghost before = list@;
    let mut list = list;
    if !listed(&list, value) {
        list.push(value);
        assert(list@[before.len() as int] == value);
        assert forall|o: OwnerId| before.contains(o) implies #[trigger] list@.contains(o) by {
            let k = choose|k: int| 0 <= k < before.len() && before[k] == o;
            assert(list@[k] == o);
        }
    }
    list
}

/// Whether `owner` is among `sleeping`.
pub(super) fn listed_asleep(sleeping: &Vec<Sleeper>, owner: OwnerId) -> (result: bool)
    ensures
        result == asleep(sleeping@, owner),
{
    let mut i: usize = 0;
    while i < sleeping.len()
        invariant
            i <= sleeping.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] sleeping@[k]).owner != owner,
        decreases sleeping.len() - i,
    {
        if sleeping[i].owner.0 == owner.0 {
            return true;
        }
        i += 1;
    }
    false
}

/// `sleeping` without what `owner` announced; with `before`, only what it
/// announced in an earlier boot than that.
pub(super) fn woken_sleepers(sleeping: Vec<Sleeper>, owner: OwnerId, before: Option<Boot>) -> (result: Vec<
    Sleeper,
>)
    ensures
        forall|k: int|
            0 <= k < result@.len() && (#[trigger] result@[k]).owner == owner ==> (before matches Some(
                boot,
            ) && result@[k].boot.0 >= boot.0),
{
    let mut sleeping = sleeping;
    let mut i: usize = 0;
    while i < sleeping.len()
        invariant
            i <= sleeping.len(),
            forall|k: int|
                0 <= k < i && (#[trigger] sleeping@[k]).owner == owner ==> (before matches Some(boot)
                    && sleeping@[k].boot.0 >= boot.0),
        decreases sleeping.len() - i,
    {
        let gone = sleeping[i].owner.0 == owner.0 && match before {
            Some(boot) => sleeping[i].boot.0 < boot.0,
            None => true,
        };
        if gone {
            let _dropped = sleeping.remove(i);
        } else {
            i += 1;
        }
    }
    sleeping
}

/// `recalled` with a live grant's `number` in it.
pub(super) fn recall_one(grants: &Vec<Grant>, recalled: Vec<GrantId>, at: usize) -> (result: Vec<GrantId>)
    requires
        at < grants@.len(),
        forall|i: int| 0 <= i < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[i]),
    ensures
        forall|i: int| 0 <= i < result@.len() ==> numbers(grants@, #[trigger] result@[i]),
{
    let number = grants[at].number;
    let ghost listed = recalled@;
    let mut recalled = recalled;
    let mut i: usize = 0;
    while i < recalled.len()
        invariant
            i <= recalled.len(),
            recalled@ == listed,
            forall|k: int| 0 <= k < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[k]),
        decreases recalled.len() - i,
    {
        if recalled[i].0 == number.0 {
            return recalled;
        }
        i += 1;
    }
    recalled.push(number);
    assert forall|k: int| 0 <= k < recalled@.len() implies numbers(grants@, #[trigger] recalled@[k]) by {
        if k == listed.len() {
            assert(grants@[at as int].number == number);
        } else {
            assert(recalled@[k] == listed[k]);
        }
    }
    recalled
}

/// Add to `told` everybody but `but` who waits for something overlapping
/// `node`.
pub(super) fn woken(waiters: &Vec<Waiter>, node: &Node, but: OwnerId, told: Vec<OwnerId>) -> (result:
    Vec<OwnerId>)
    ensures
        forall|o: OwnerId| told@.contains(o) ==> #[trigger] result@.contains(o),
        forall|w: int|
            0 <= w < waiters@.len() && (#[trigger] waiters@[w]).who != but && overlapping(
                waiters@[w].node@,
                node@,
            ) ==> result@.contains(waiters@[w].who),
{
    let ghost start = told@;
    let mut told = told;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len(),
            forall|o: OwnerId| start.contains(o) ==> #[trigger] told@.contains(o),
            forall|w: int|
                0 <= w < i && (#[trigger] waiters@[w]).who != but && overlapping(
                    waiters@[w].node@,
                    node@,
                ) ==> told@.contains(waiters@[w].who),
        decreases waiters.len() - i,
    {
        if waiters[i].who.0 != but.0 && overlaps(&waiters[i].node, node) {
            told = with(told, waiters[i].who);
        }
        i += 1;
    }
    told
}

pub(super) fn find_grant(grants: &Vec<Grant>, owner: OwnerId, number: GrantId) -> (found: Option<usize>)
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
        if grants[i].owner.0 == owner.0 && grants[i].number.0 == number.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(super) fn find_log(logs: &Vec<Log>, owner: OwnerId) -> (found: Option<usize>)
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
        if logs[i].owner.0 == owner.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// `who` was let at `touched`: what it waited for there is served. Its other
/// requests keep their place.
pub(super) fn served(waiters: Vec<Waiter>, who: OwnerId, touched: &Vec<Node>) -> (result: Vec<Waiter>)
    ensures
        result@.len() <= waiters@.len(),
        forall|w: int| 0 <= w < result@.len() ==> waiters@.contains(#[trigger] result@[w]),
{
    let ghost all = waiters@;
    let mut waiters = waiters;
    let mut i: usize = 0;
    assert forall|w: int| 0 <= w < waiters@.len() implies all.contains(#[trigger] waiters@[w]) by {}
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all.len(),
            forall|w: int| 0 <= w < waiters@.len() ==> all.contains(#[trigger] waiters@[w]),
        decreases waiters.len() - i,
    {
        if waiters[i].who.0 == who.0 && among(&waiters[i].node, touched) {
            let ghost before = waiters@;
            let _dropped = waiters.remove(i);
            assert forall|w: int| 0 <= w < waiters@.len() implies all.contains(
                #[trigger] waiters@[w],
            ) by {
                let at = if w < i { w } else { w + 1 };
                assert(waiters@[w] == before[at]);
            }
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
pub(super) fn forget(waiters: Vec<Waiter>, who: OwnerId) -> (result: Vec<Waiter>)
    ensures
        result@.len() <= waiters@.len(),
        forall|w: int|
            0 <= w < waiters@.len() && (#[trigger] waiters@[w]).who != who ==> result@.contains(
                waiters@[w],
            ),
{
    let ghost all = waiters@;
    let mut waiters = waiters;
    let mut i: usize = 0;
    assert forall|w: int| 0 <= w < all.len() implies waiters@.contains(#[trigger] all[w]) by {
        assert(waiters@[w] == all[w]);
    }
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all.len(),
            forall|w: int|
                0 <= w < all.len() && (#[trigger] all[w]).who != who ==> waiters@.contains(all[w]),
        decreases waiters.len() - i,
    {
        if waiters[i].who.0 == who.0 {
            let ghost before = waiters@;
            let _dropped = waiters.remove(i);
            assert forall|w: int| 0 <= w < all.len() && (#[trigger] all[w]).who != who implies waiters@.contains(
                all[w],
            ) by {
                let k = choose|k: int| 0 <= k < before.len() && before[k] == all[w];
                let at = if k < i { k } else { k - 1 };
                assert(waiters@[at] == before[k]);
            }
        } else {
            i += 1;
        }
    }
    waiters
}

/// `who` asked for `node` again. A full table records nobody new: they are
/// told to wait all the same, and ask again.
pub(super) fn waiting(
    waiters: Vec<Waiter>,
    who: OwnerId,
    node: &Node,
    moves: bool,
    until: Millis,
) -> (result: Vec<Waiter>)
    requires
        waiters@.len() <= MAX_WAITERS,
    ensures
        result@.len() <= MAX_WAITERS,
        // Nobody waits for anything that did not before, but `who` for `node`.
        forall|w: int|
            0 <= w < result@.len() ==> waiters@.contains(#[trigger] result@[w]) || (result@[w].who
                == who && result@[w].node@ == node@ && result@[w].moves == moves),
{
    let ghost all = waiters@;
    let mut waiters = waiters;
    let mut i: usize = 0;
    assert forall|w: int| 0 <= w < waiters@.len() implies all.contains(#[trigger] waiters@[w]) by {}
    while i < waiters.len()
        invariant
            i <= waiters.len() <= all.len() <= MAX_WAITERS,
            forall|w: int| 0 <= w < waiters@.len() ==> all.contains(#[trigger] waiters@[w]),
        decreases waiters.len() - i,
    {
        if waiters[i].who.0 == who.0 && waiters[i].moves == moves && is_covered(&waiters[i].node, node)
            && is_covered(node, &waiters[i].node) {
            let ghost before = waiters@;
            let _dropped = waiters.remove(i);
            assert forall|w: int| 0 <= w < waiters@.len() implies all.contains(
                #[trigger] waiters@[w],
            ) by {
                let at = if w < i { w } else { w + 1 };
                assert(waiters@[w] == before[at]);
            }
        } else {
            i += 1;
        }
    }
    if waiters.len() < MAX_WAITERS {
        let made = Waiter { who, node: prefix(node, node.len()), moves, until };
        assert(made.node@ =~= node@);
        waiters.push(made);
    }
    waiters
}

/// Waiters that have stopped asking go.
pub(super) fn gave_up(waiters: Vec<Waiter>, now: Millis) -> (result: Vec<Waiter>)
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
        if waiters[i].until.0 <= now.0 {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters
}

/// Whether grant `number` is `owner`'s.
pub(super) fn find_grant_owner(grants: &Vec<Grant>, number: GrantId, owner: OwnerId) -> (result:
    bool)
    ensures
        result == holds(grants@, number, owner),
{
    find_grant(grants, owner, number).is_some()
}

}
