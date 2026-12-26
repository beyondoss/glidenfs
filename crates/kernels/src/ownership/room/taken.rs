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

/// What a change that ran took of its grant's room, kept until the volume
/// holds the change for good. A restart runs it again, so what a restart is
/// given of the room is what is left and all of this ([`listing`]).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Taken {
    /// Whose log it is.
    pub owner: OwnerId,
    /// The grant it came from.
    pub number: GrantId,
    /// The change's position in the log.
    pub at: Position,
    /// What it took.
    pub took: Disk,
}

/// What the changes past `upto` took of grant `number`.
pub open spec fn since(taken: Seq<Taken>, number: GrantId, upto: Position) -> (int, int)
    decreases taken.len(),
{
    if taken.len() == 0 {
        (0, 0)
    } else {
        let before = since(taken.drop_last(), number, upto);
        let last = taken.last();
        if last.number == number && last.at.0 > upto.0 {
            (before.0 + last.took.blocks, before.1 + last.took.inodes)
        } else {
            before
        }
    }
}

fn taken_since(taken: &Vec<Taken>, number: GrantId, upto: Position) -> (result: Disk)
    ensures
        result.blocks == capped(since(taken@, number, upto).0),
        result.inodes == capped(since(taken@, number, upto).1),
{
    let mut sum = Disk { blocks: 0, inodes: 0 };
    let mut i: usize = 0;
    while i < taken.len()
        invariant
            i <= taken@.len(),
            sum.blocks == capped(since(taken@.take(i as int), number, upto).0),
            sum.inodes == capped(since(taken@.take(i as int), number, upto).1),
            since(taken@.take(i as int), number, upto).0 >= 0,
            since(taken@.take(i as int), number, upto).1 >= 0,
        decreases taken@.len() - i,
    {
        assert(taken@.take(i + 1).drop_last() =~= taken@.take(i as int));
        if taken[i].number.0 == number.0 && taken[i].at.0 > upto.0 {
            sum = Disk {
                blocks: sum.blocks.saturating_add(taken[i].took.blocks),
                inodes: sum.inodes.saturating_add(taken[i].took.inodes),
            };
        }
        i += 1;
    }
    assert(taken@.take(i as int) =~= taken@);
    sum
}

/// The room of grant `number` as a server that restarts with the log saved up
/// to `upto` is to keep it: it runs every later change again, and takes each
/// from this.
pub open spec fn at_saved(rooms: Seq<Promise>, taken: Seq<Taken>, number: GrantId, upto: Position) -> Disk {
    Disk {
        blocks: capped(left(rooms, number).blocks + capped(since(taken, number, upto).0)),
        inodes: capped(left(rooms, number).inodes + capped(since(taken, number, upto).1)),
    }
}

pub fn room_at_saved(rooms: &Vec<Promise>, taken: &Vec<Taken>, number: GrantId, upto: Position) -> (result:
    Disk)
    ensures
        result == at_saved(rooms@, taken@, number, upto),
{
    let now = left_of(rooms, number);
    let more = taken_since(taken, number, upto);
    Disk {
        blocks: now.blocks.saturating_add(more.blocks),
        inodes: now.inodes.saturating_add(more.inodes),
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

/// Whether what `one` took is still to be counted once `owner`'s log is saved
/// up to `upto`.
pub open spec fn still_due(grants: Seq<Grant>, one: Taken, owner: OwnerId, upto: Position) -> bool {
    (one.owner != owner || one.at.0 > upto.0) && live_number(grants, one.number)
}

/// What is still to be kept once `owner`'s log is saved up to `upto`: what a
/// later change of a live grant took. Nothing else is run again.
pub fn unsaved(grants: &Vec<Grant>, taken: &Vec<Taken>, owner: OwnerId, upto: Position) -> (result:
    Vec<Taken>)
    ensures
        result@ == taken@.filter(|one: Taken| still_due(grants@, one, owner, upto)),
{
    let ghost due = |one: Taken| still_due(grants@, one, owner, upto);
    let mut result: Vec<Taken> = Vec::new();
    let mut i: usize = 0;
    proof {
        reveal(Seq::filter);
        assert(taken@.take(0) =~= Seq::<Taken>::empty());
    }
    while i < taken.len()
        invariant
            i <= taken@.len(),
            due == (|one: Taken| still_due(grants@, one, owner, upto)),
            result@ == taken@.take(i as int).filter(due),
        decreases taken@.len() - i,
    {
        let one = taken[i];
        proof {
            reveal(Seq::filter);
            assert(taken@.take(i + 1).drop_last() =~= taken@.take(i as int));
            assert(taken@.take(i + 1).last() == one);
        }
        if (one.owner.0 != owner.0 || one.at.0 > upto.0) && live_grant(grants, one.number) {
            result.push(one);
        }
        i += 1;
    }
    assert(taken@.take(i as int) =~= taken@);
    result
}

/// A save loses nothing a restart needs: a live grant's room, counted from the
/// position saved or a later one, is what it was.
pub proof fn saving_keeps_room(
    grants: Seq<Grant>,
    taken: Seq<Taken>,
    owner: OwnerId,
    upto: Position,
    number: GrantId,
    later: Position,
)
    requires
        live_number(grants, number),
        later.0 >= upto.0,
    ensures
        since(taken.filter(|one: Taken| still_due(grants, one, owner, upto)), number, later)
            == since(taken, number, later),
    decreases taken.len(),
{
    reveal(Seq::filter);
    let due = |one: Taken| still_due(grants, one, owner, upto);
    if taken.len() > 0 {
        saving_keeps_room(grants, taken.drop_last(), owner, upto, number, later);
        let before = taken.drop_last().filter(due);
        assert(before.push(taken.last()).drop_last() =~= before);
    }
}

/// Take what the change at `at` of `owner`'s log took under grant `number`
/// from what is kept for it, and remember it until it is saved: in one step, so
/// that what a restart is given never lacks a change it will run again.
pub fn charged(
    grants: &Vec<Grant>,
    rooms: &Vec<Promise>,
    taken: &mut Vec<Taken>,
    owner: OwnerId,
    number: GrantId,
    at: Position,
    took: Disk,
) -> (result: Vec<Promise>)
    ensures
        final(taken)@ == old(taken)@.push(Taken { owner, number, at, took }),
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
            upto.0 < at.0 && live_number(grants@, of) ==> {
                let now = #[trigger] at_saved(result@, final(taken)@, of, upto);
                let was = at_saved(rooms@, old(taken)@, of, upto);
                now.blocks >= was.blocks && now.inodes >= was.inodes
            },
{
    let one = Taken { owner, number, at, took };
    taken.push(one);
    let result = spent(grants, rooms, number, took);
    assert forall|of: GrantId, upto: Position|
        upto.0 < at.0 && live_number(grants@, of) implies {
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
        charging_keeps_room(rooms@, result@, old(taken)@, one, of, upto);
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

/// A restart that has not saved the change at `at` is given no less for having
/// had it run.
pub proof fn charging_keeps_room(
    rooms: Seq<Promise>,
    after: Seq<Promise>,
    taken: Seq<Taken>,
    one: Taken,
    of: GrantId,
    upto: Position,
)
    requires
        upto.0 < one.at.0,
        left(after, of).blocks == (if of == one.number {
            less(left(rooms, of).blocks as int, one.took.blocks as int)
        } else {
            left(rooms, of).blocks as int
        }),
        left(after, of).inodes == (if of == one.number {
            less(left(rooms, of).inodes as int, one.took.inodes as int)
        } else {
            left(rooms, of).inodes as int
        }),
    ensures
        at_saved(after, taken.push(one), of, upto).blocks >= at_saved(rooms, taken, of, upto).blocks,
        at_saved(after, taken.push(one), of, upto).inodes >= at_saved(rooms, taken, of, upto).inodes,
{
    assert(taken.push(one).drop_last() =~= taken);
    since_is_natural(taken, of, upto);
}

proof fn since_is_natural(taken: Seq<Taken>, number: GrantId, upto: Position)
    ensures
        since(taken, number, upto).0 >= 0,
        since(taken, number, upto).1 >= 0,
    decreases taken.len(),
{
    if taken.len() > 0 {
        since_is_natural(taken.drop_last(), number, upto);
    }
}

}
