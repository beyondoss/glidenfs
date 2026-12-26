//! Whether a change fits its grant's room, and why the change of a holder that
//! keeps to what it was told always does.
use vstd::prelude::*;

use super::super::GrantId;
#[cfg(verus_keep_ghost)]
use super::super::holder::{Entry, owed};
use super::{Disk, left_of};
#[cfg(verus_keep_ghost)]
use super::{Promise, left};
use alloc::vec::Vec;

verus! {

/// A change that takes `took` is within what is left to grant `number`.
pub open spec fn fits(rooms: Seq<Promise>, number: GrantId, took: Disk) -> bool {
    took.blocks <= left(rooms, number).blocks && took.inodes <= left(rooms, number).inodes
}

/// [`fits`], decided. A change that does not is not run: it would take disk
/// kept for somebody else.
pub fn fits_room(rooms: &Vec<Promise>, number: GrantId, took: Disk) -> (result: bool)
    ensures
        result == fits(rooms@, number, took),
{
    let now = left_of(rooms, number);
    took.blocks <= now.blocks && took.inodes <= now.inodes
}

/// What a holder may still spend of grant `number` and what its changes that
/// the server has not run take are together no more than the server has left.
pub open spec fn covered(pending: Seq<Entry>, number: GrantId, held: (int, int), left: Disk) -> bool {
    &&& 0 <= held.0
    &&& 0 <= held.1
    &&& held.0 + owed(pending, number).0 <= left.blocks
    &&& held.1 + owed(pending, number).1 <= left.inodes
}

proof fn owed_is_natural(pending: Seq<Entry>, number: GrantId)
    ensures
        owed(pending, number).0 >= 0,
        owed(pending, number).1 >= 0,
    decreases pending.len(),
{
    if pending.len() > 0 {
        owed_is_natural(pending.drop_last(), number);
    }
}

/// [`owed`], counted from the front.
proof fn owed_first(pending: Seq<Entry>, number: GrantId)
    requires
        pending.len() > 0,
        pending[0].number == number,
    ensures
        owed(pending, number).0 == pending[0].takes.blocks + owed(pending.drop_first(), number).0,
        owed(pending, number).1 == pending[0].takes.inodes + owed(pending.drop_first(), number).1,
    decreases pending.len(),
{
    if pending.len() == 1 {
        assert(pending.drop_last() =~= Seq::<Entry>::empty());
        assert(pending.drop_first() =~= Seq::<Entry>::empty());
    } else {
        owed_first(pending.drop_last(), number);
        assert(pending.drop_first().drop_last() =~= pending.drop_last().drop_first());
    }
}

/// A holder told what is left, less what it has yet to see run, is covered
/// (`holder::grants`, on a GRANT, a top-up and every answer that says room).
pub proof fn what_is_told_is_covered(pending: Seq<Entry>, number: GrantId, left: Disk)
    requires
        owed(pending, number).0 <= left.blocks,
        owed(pending, number).1 <= left.inodes,
    ensures
        covered(
            pending,
            number,
            (left.blocks - owed(pending, number).0, left.inodes - owed(pending, number).1),
            left,
        ),
{
}

/// A change a holder logs out of what it may spend leaves it covered
/// (`holder::call`: what is logged as taken is what its grant's room lost).
pub proof fn a_logged_change_stays_covered(
    pending: Seq<Entry>,
    entry: Entry,
    held: (int, int),
    left: Disk,
)
    requires
        covered(pending, entry.number, held, left),
        entry.takes.blocks <= held.0,
        entry.takes.inodes <= held.1,
    ensures
        covered(
            pending.push(entry),
            entry.number,
            (held.0 - entry.takes.blocks, held.1 - entry.takes.inodes),
            left,
        ),
{
    assert(pending.push(entry).drop_last() =~= pending);
}

/// The next change of a covered holder is never refused for room, and the
/// holder is covered still once the server has taken it from what is left.
pub proof fn a_covered_change_fits(
    pending: Seq<Entry>,
    rooms: Seq<Promise>,
    held: (int, int),
)
    requires
        pending.len() > 0,
        covered(pending, pending[0].number, held, left(rooms, pending[0].number)),
    ensures
        fits(rooms, pending[0].number, pending[0].takes),
        covered(
            pending.drop_first(),
            pending[0].number,
            held,
            Disk {
                blocks: (left(rooms, pending[0].number).blocks - pending[0].takes.blocks) as u64,
                inodes: (left(rooms, pending[0].number).inodes - pending[0].takes.inodes) as u64,
            },
        ),
{
    owed_first(pending, pending[0].number);
    owed_is_natural(pending.drop_first(), pending[0].number);
}

}
