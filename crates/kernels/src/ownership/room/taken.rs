//! What the changes not yet saved took of their grants' room: a restart runs
//! them again, so what it is given of each grant is what is left and all of
//! that.
#![allow(
    missing_docs,
    clippy::indexing_slicing,
    reason = "Verus makes accessors that have none, and proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::super::server::Grant;
use super::super::{GrantId, OwnerId, Position};
#[cfg(verus_keep_ghost)]
use super::left;
use super::{Disk, Promise, left_of, spent};
#[cfg(verus_keep_ghost)]
use super::{capped, less, lists};

verus! {

/// What the changes not yet saved took of one grant's room: a restart runs
/// them again, so what it is given of the room is what is left and this
/// ([`listing`]). Two figures, not a list of changes: a flush saves what had
/// run when it was asked for, so that position is all that has to be told
/// apart, and what is kept is bounded by the grants.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Taken {
    /// Whose log it is.
    pub owner: OwnerId,
    /// The grant it came from.
    pub number: GrantId,
    /// What had run when the last flush was asked for.
    pub cut: Position,
    /// What the changes up to `cut` took that may not be saved yet.
    pub before: Disk,
    /// What the changes past `cut` took.
    pub after: Disk,
}

/// The row of grant `number`.
pub open spec fn row_of(taken: Seq<Taken>, number: GrantId) -> Option<Taken>
    decreases taken.len(),
{
    if taken.len() == 0 {
        None
    } else if taken[0].number == number {
        Some(taken[0])
    } else {
        row_of(taken.drop_first(), number)
    }
}

/// What a restart that reads the log as saved up to `upto` has to add to what
/// is left of grant `number`: no less than what the changes past `upto` took.
pub open spec fn due(taken: Seq<Taken>, number: GrantId, upto: Position) -> (int, int) {
    match row_of(taken, number) {
        None => (0, 0),
        Some(row) => if upto.0 >= row.cut.0 {
            (row.after.blocks as int, row.after.inodes as int)
        } else {
            (row.before.blocks + row.after.blocks, row.before.inodes + row.after.inodes)
        },
    }
}

/// The room of grant `number` as a server that restarts with the log saved up
/// to `upto` is to keep it: it runs every later change again, and takes each
/// from this.
pub open spec fn at_saved(rooms: Seq<Promise>, taken: Seq<Taken>, number: GrantId, upto: Position) -> Disk {
    Disk {
        blocks: capped(left(rooms, number).blocks + due(taken, number, upto).0),
        inodes: capped(left(rooms, number).inodes + due(taken, number, upto).1),
    }
}

pub open spec fn summed(a: Disk, b: Disk) -> Disk {
    Disk { blocks: capped(a.blocks + b.blocks), inodes: capped(a.inodes + b.inodes) }
}

fn sum(a: Disk, b: Disk) -> (result: Disk)
    ensures
        result == summed(a, b),
{
    Disk {
        blocks: a.blocks.saturating_add(b.blocks),
        inodes: a.inodes.saturating_add(b.inodes),
    }
}

fn find(taken: &Vec<Taken>, number: GrantId) -> (result: Option<usize>)
    ensures
        match result {
            Some(i) => i < taken@.len() && taken@[i as int].number == number && row_of(taken@, number)
                == Some(taken@[i as int]) && forall|k: int|
                0 <= k < i ==> (#[trigger] taken@[k]).number != number,
            None => row_of(taken@, number) is None,
        },
{
    let mut i: usize = 0;
    assert(taken@.skip(0) =~= taken@);
    while i < taken.len()
        invariant
            i <= taken@.len(),
            row_of(taken@, number) == row_of(taken@.skip(i as int), number),
            forall|k: int| 0 <= k < i ==> (#[trigger] taken@[k]).number != number,
        decreases taken@.len() - i,
    {
        assert(taken@.skip(i as int).drop_first() =~= taken@.skip(i + 1));
        if taken[i].number.0 == number.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn room_at_saved(rooms: &Vec<Promise>, taken: &Vec<Taken>, number: GrantId, upto: Position) -> (result:
    Disk)
    ensures
        result == at_saved(rooms@, taken@, number, upto),
{
    let now = left_of(rooms, number);
    match find(taken, number) {
        None => now,
        Some(i) => {
            let row = taken[i];
            let more = if upto.0 >= row.cut.0 {
                row.after
            } else {
                sum(row.before, row.after)
            };
            sum(now, more)
        },
    }
}

proof fn row_pushed(taken: Seq<Taken>, one: Taken, number: GrantId)
    ensures
        row_of(taken.push(one), number) == if row_of(taken, number) is Some {
            row_of(taken, number)
        } else if one.number == number {
            Some(one)
        } else {
            None
        },
    decreases taken.len(),
{
    if taken.len() == 0 {
        assert(taken.push(one).drop_first() =~= taken);
    } else {
        assert(taken.push(one).drop_first() =~= taken.drop_first().push(one));
        row_pushed(taken.drop_first(), one, number);
    }
}

proof fn row_replaced(taken: Seq<Taken>, i: int, one: Taken, number: GrantId)
    requires
        0 <= i < taken.len(),
        taken[i].number == one.number,
        forall|k: int| 0 <= k < i ==> (#[trigger] taken[k]).number != one.number,
    ensures
        row_of(taken.update(i, one), number) == if number == one.number {
            Some(one)
        } else {
            row_of(taken, number)
        },
    decreases taken.len(),
{
    if i == 0 {
        assert(taken.update(i, one).drop_first() =~= taken.drop_first());
    } else {
        assert(taken.update(i, one).drop_first() =~= taken.drop_first().update(i - 1, one));
        assert forall|k: int| 0 <= k < i - 1 implies (#[trigger] taken.drop_first()[k]).number
            != one.number by {
            assert(taken.drop_first()[k] == taken[k + 1]);
        }
        assert(taken[0].number != one.number);
        row_replaced(taken.drop_first(), i - 1, one, number);
    }
}

proof fn row_mapped(taken: Seq<Taken>, change: spec_fn(Taken) -> Taken, number: GrantId)
    requires
        forall|one: Taken| (#[trigger] change(one)).number == one.number,
    ensures
        row_of(taken.map_values(change), number) == match row_of(taken, number) {
            Some(one) => Some(change(one)),
            None => None,
        },
    decreases taken.len(),
{
    if taken.len() > 0 {
        assert(taken.map_values(change).drop_first() =~= taken.drop_first().map_values(change));
        row_mapped(taken.drop_first(), change, number);
    }
}

/// A row for each of `owner`'s grants: what its mark lists when it says the
/// log is saved up to `upto`.
pub fn listing(
    grants: &Vec<Grant>,
    rooms: &Vec<Promise>,
    taken: &Vec<Taken>,
    owner: OwnerId,
    upto: Position,
) -> (result: Vec<Promise>)
    ensures
        forall|k: int|
            0 <= k < result@.len() ==> (#[trigger] result@[k]).left == at_saved(
                rooms@,
                taken@,
                result@[k].number,
                upto,
            ),
        forall|i: int|
            0 <= i < grants@.len() && (#[trigger] grants@[i]).owner == owner ==> lists(
                result@,
                grants@[i].number,
            ),
{
    let mut result: Vec<Promise> = Vec::new();
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            forall|k: int|
                0 <= k < result@.len() ==> (#[trigger] result@[k]).left == at_saved(
                    rooms@,
                    taken@,
                    result@[k].number,
                    upto,
                ),
            forall|j: int|
                0 <= j < i && (#[trigger] grants@[j]).owner == owner ==> lists(
                    result@,
                    grants@[j].number,
                ),
        decreases grants@.len() - i,
    {
        if grants[i].owner.0 == owner.0 {
            let number = grants[i].number;
            let ghost before = result@;
            result.push(Promise { number, left: room_at_saved(rooms, taken, number, upto) });
            assert forall|j: int|
                0 <= j <= i && (#[trigger] grants@[j]).owner == owner implies lists(
                result@,
                grants@[j].number,
            ) by {
                if j < i {
                    let k = choose|k: int|
                        0 <= k < before.len() && (#[trigger] before[k]).number == grants@[j].number;
                    assert(result@[k] == before[k]);
                } else {
                    assert(result@[before.len() as int].number == number);
                }
            }
        }
        i += 1;
    }
    result
}

/// Grant `number` is among `grants`.
pub open spec fn live_number(grants: Seq<Grant>, number: GrantId) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == number
}

fn live_grant(grants: &Vec<Grant>, number: GrantId) -> (result: bool)
    ensures
        result == live_number(grants@, number),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] grants@[k]).number != number,
        decreases grants@.len() - i,
    {
        if grants[i].number.0 == number.0 {
            assert(grants@[i as int].number == number);
            return true;
        }
        i += 1;
    }
    false
}

/// The rows of live grants: no other is read again.
fn pruned(grants: &Vec<Grant>, taken: &Vec<Taken>) -> (result: Vec<Taken>)
    ensures
        forall|number: GrantId|
            live_number(grants@, number) ==> #[trigger] row_of(result@, number) == row_of(
                taken@,
                number,
            ),
{
    let mut result: Vec<Taken> = Vec::new();
    let mut i: usize = 0;
    assert(taken@.take(0) =~= Seq::<Taken>::empty());
    while i < taken.len()
        invariant
            i <= taken@.len(),
            forall|number: GrantId|
                live_number(grants@, number) ==> #[trigger] row_of(result@, number) == row_of(
                    taken@.take(i as int),
                    number,
                ),
        decreases taken@.len() - i,
    {
        let one = taken[i];
        let ghost before = result@;
        proof {
            assert(taken@.take(i + 1) =~= taken@.take(i as int).push(one));
        }
        if live_grant(grants, one.number) {
            result.push(one);
        }
        assert forall|number: GrantId| live_number(grants@, number) implies #[trigger] row_of(
            result@,
            number,
        ) == row_of(taken@.take(i + 1), number) by {
            row_pushed(taken@.take(i as int), one, number);
            row_pushed(before, one, number);
            assert(row_of(before, number) == row_of(taken@.take(i as int), number));
        }
        i += 1;
    }
    assert(taken@.take(i as int) =~= taken@);
    result
}

/// What a row is once a flush of `owner`'s log up to `upto` is asked for.
pub open spec fn cut_row(one: Taken, owner: OwnerId, upto: Position) -> Taken {
    if one.owner == owner {
        Taken {
            cut: upto,
            before: summed(one.before, one.after),
            after: Disk { blocks: 0, inodes: 0 },
            ..one
        }
    } else {
        one
    }
}

/// A flush of `owner`'s log up to `upto`, all that has run, is asked for: what
/// ran until now is what it saves.
pub fn cut_flush(taken: &Vec<Taken>, owner: OwnerId, upto: Position) -> (result: Vec<Taken>)
    ensures
        result@ == taken@.map_values(|one: Taken| cut_row(one, owner, upto)),
        // Until it has saved them, a restart is given no less than before.
        forall|rooms: Seq<Promise>, number: GrantId, saved: Position|
            saved.0 < upto.0 ==> {
                let now = #[trigger] at_saved(rooms, result@, number, saved);
                let was = at_saved(rooms, taken@, number, saved);
                now.blocks >= was.blocks && now.inodes >= was.inodes
            },
{
    let ghost change = |one: Taken| cut_row(one, owner, upto);
    let mut result: Vec<Taken> = Vec::new();
    let mut i: usize = 0;
    while i < taken.len()
        invariant
            i <= taken@.len(),
            change == (|one: Taken| cut_row(one, owner, upto)),
            result@ == taken@.take(i as int).map_values(change),
        decreases taken@.len() - i,
    {
        let one = taken[i];
        result.push(
            if one.owner.0 == owner.0 {
                Taken {
                    cut: upto,
                    before: sum(one.before, one.after),
                    after: Disk { blocks: 0, inodes: 0 },
                    ..one
                }
            } else {
                one
            },
        );
        assert(result@ =~= taken@.take(i + 1).map_values(change));
        i += 1;
    }
    assert(taken@.take(i as int) =~= taken@);
    assert forall|rooms: Seq<Promise>, number: GrantId, saved: Position| saved.0 < upto.0 implies {
        let now = #[trigger] at_saved(rooms, result@, number, saved);
        let was = at_saved(rooms, taken@, number, saved);
        now.blocks >= was.blocks && now.inodes >= was.inodes
    } by {
        row_mapped(taken@, change, number);
    }
    result
}

/// What a row is once `owner`'s log is saved up to `durable`.
pub open spec fn saved_row(one: Taken, owner: OwnerId, durable: Position) -> Taken {
    if one.owner == owner && durable.0 >= one.cut.0 {
        Taken { before: Disk { blocks: 0, inodes: 0 }, ..one }
    } else {
        one
    }
}

/// `owner`'s log is saved up to `durable`: what that covers is not run again.
pub fn saved(taken: &Vec<Taken>, owner: OwnerId, durable: Position) -> (result: Vec<Taken>)
    ensures
        result@ == taken@.map_values(|one: Taken| saved_row(one, owner, durable)),
        // A save loses nothing a restart needs.
        forall|rooms: Seq<Promise>, number: GrantId, later: Position|
            later.0 >= durable.0 ==> #[trigger] at_saved(rooms, result@, number, later) == at_saved(
                rooms,
                taken@,
                number,
                later,
            ),
{
    let ghost change = |one: Taken| saved_row(one, owner, durable);
    let mut result: Vec<Taken> = Vec::new();
    let mut i: usize = 0;
    while i < taken.len()
        invariant
            i <= taken@.len(),
            change == (|one: Taken| saved_row(one, owner, durable)),
            result@ == taken@.take(i as int).map_values(change),
        decreases taken@.len() - i,
    {
        let one = taken[i];
        result.push(
            if one.owner.0 == owner.0 && durable.0 >= one.cut.0 {
                Taken { before: Disk { blocks: 0, inodes: 0 }, ..one }
            } else {
                one
            },
        );
        assert(result@ =~= taken@.take(i + 1).map_values(change));
        i += 1;
    }
    assert(taken@.take(i as int) =~= taken@);
    assert forall|rooms: Seq<Promise>, number: GrantId, later: Position|
        later.0 >= durable.0 implies #[trigger] at_saved(rooms, result@, number, later) == at_saved(
        rooms,
        taken@,
        number,
        later,
    ) by {
        row_mapped(taken@, change, number);
    }
    result
}

/// Take what a change of `owner`'s log took under grant `number` from what is
/// kept for it, and remember it until it is saved: in one step, so that what a
/// restart is given never lacks a change it will run again.
pub fn charged(
    grants: &Vec<Grant>,
    rooms: &Vec<Promise>,
    taken: &mut Vec<Taken>,
    owner: OwnerId,
    number: GrantId,
    took: Disk,
) -> (result: Vec<Promise>)
    ensures
        result@.len() == grants@.len(),
        forall|i: int|
            0 <= i < grants@.len() ==> {
                let of = (#[trigger] grants@[i]).number;
                let had = left(rooms@, of);
                result@[i].number == of && result@[i].left.blocks == (if of == number {
                    less(had.blocks as int, took.blocks as int)
                } else {
                    had.blocks as int
                }) && result@[i].left.inodes == (if of == number {
                    less(had.inodes as int, took.inodes as int)
                } else {
                    had.inodes as int
                })
            },
        // Until the change is saved, a restart is given of every live grant no
        // less than before it ran.
        forall|of: GrantId, upto: Position|
            live_number(grants@, of) ==> {
                let now = #[trigger] at_saved(result@, final(taken)@, of, upto);
                let was = at_saved(rooms@, old(taken)@, of, upto);
                now.blocks >= was.blocks && now.inodes >= was.inodes
            },
{
    match find(taken, number) {
        Some(i) => {
            let row = taken[i];
            let one = Taken { after: sum(row.after, took), ..row };
            taken.set(i, one);
            assert forall|of: GrantId| #[trigger] row_of(taken@, of) == if of == number {
                Some(one)
            } else {
                row_of(old(taken)@, of)
            } by {
                row_replaced(old(taken)@, i as int, one, of);
            }
        },
        None => {
            let mut kept = pruned(grants, taken);
            let ghost before = kept@;
            let one = Taken {
                owner,
                number,
                cut: Position(0),
                before: Disk { blocks: 0, inodes: 0 },
                after: took,
            };
            kept.push(one);
            assert forall|of: GrantId| live_number(grants@, of) implies #[trigger] row_of(
                kept@,
                of,
            ) == if of == number {
                Some(one)
            } else {
                row_of(old(taken)@, of)
            } by {
                row_pushed(before, one, of);
                assert(row_of(before, of) == row_of(old(taken)@, of));
            }
            *taken = kept;
        },
    }
    let result = spent(grants, rooms, number, took);
    assert forall|of: GrantId, upto: Position| live_number(grants@, of) implies {
        let now = #[trigger] at_saved(result@, taken@, of, upto);
        let was = at_saved(rooms@, old(taken)@, of, upto);
        now.blocks >= was.blocks && now.inodes >= was.inodes
    } by {
        let i = choose|i: int| 0 <= i < grants@.len() && (#[trigger] grants@[i]).number == of;
        assert(result@[i].number == of);
        first_row(result@, of, i);
        let j = choose|j: int|
            0 <= j < result@.len() && (#[trigger] result@[j]).number == of && left(result@, of)
                == result@[j].left;
        assert(grants@[j].number == of);
    }
    result
}

/// What is left to a grant with a row is what one of its rows says.
proof fn first_row(rooms: Seq<Promise>, number: GrantId, i: int)
    requires
        0 <= i < rooms.len(),
        rooms[i].number == number,
    ensures
        exists|j: int|
            0 <= j < rooms.len() && (#[trigger] rooms[j]).number == number && left(rooms, number)
                == rooms[j].left,
    decreases rooms.len(),
{
    if rooms[0].number != number {
        let rest = rooms.drop_first();
        assert(rest[i - 1] == rooms[i]);
        first_row(rest, number, i - 1);
        let j = choose|j: int|
            0 <= j < rest.len() && (#[trigger] rest[j]).number == number && left(rest, number)
                == rest[j].left;
        assert(rooms[j + 1] == rest[j]);
    } else {
        assert(rooms[0].number == number);
    }
}

}
