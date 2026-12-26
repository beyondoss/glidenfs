//! The disk a holder may fill without asking, and what is kept for it.
//!
//! A grant is given room: blocks and inodes the volume keeps for the changes
//! its holder logs under it. No plain request may take them, the holder's own
//! included; only a change of the log does, and takes them from what is left.
//! The two sides count a change with the same [`takes`], so what a holder
//! answers alone is never more than what is kept for it, and the program that
//! asks for more is told at its own call.
//!
//! What [`takes`] says of ext4 (4 KiB blocks, `extent` and `dir_index`) is
//! assumed, not proven: a new name splits at most one leaf and one index block
//! of its folder, and a write adds at most one block of the extent tree for
//! each [`EXTENT`] blocks, and one more.
#![allow(
    missing_docs,
    clippy::indexing_slicing,
    reason = "Verus makes accessors that have none, and proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::server::Grant;
use super::{CAP_BYTES, CAP_ENTRIES, GrantId, OwnerId, Position, Principal};

verus! {

/// The block of the file system, which room is counted in.
pub const BLOCK: u64 = 4096;

/// The most a new name adds to its folder.
pub const NAME_BLOCKS: u64 = 2;

/// Blocks of data one block of extents is counted for.
pub const EXTENT: u64 = 128;

/// Blocks and inodes of the volume.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Disk {
    /// Blocks of [`BLOCK`] bytes.
    pub blocks: u64,
    /// Inodes.
    pub inodes: u64,
}

/// The most one grant is given: a holder's cap of data, and of entries at what
/// the dearest of them takes.
pub const SHARE: Disk = Disk {
    blocks: CAP_BYTES / BLOCK + (NAME_BLOCKS + 1) * CAP_ENTRIES,
    inodes: CAP_ENTRIES,
};

/// What the server makes for itself beside a grant, once, at no request's
/// count: the folder of hidden names and an owner's mark file. Left free by a
/// GRANT's offer and by every plain request while room is kept.
pub const OWN: Disk = Disk { blocks: 2, inodes: 2 };

/// No grant is made with less: it could answer next to nothing.
pub const LEAST: Disk = Disk { blocks: 1024, inodes: 64 };

/// What a change takes of the volume.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Takes {
    /// No block and no inode: a remove, new attributes.
    Nothing,
    /// Data written in a file.
    Write {
        /// Where it starts.
        offset: u64,
        /// How many bytes.
        len: u64,
    },
    /// A new file.
    File,
    /// A new folder, and its first block.
    Folder,
    /// A new symbolic link, and the block of a long target.
    Symlink,
    /// A name for what already is: a rename, a link, a kept name.
    Name,
}

/// The blocks `len` bytes at `offset` touch.
pub open spec fn touched(offset: u64, len: u64) -> int {
    if len == 0 {
        0
    } else {
        (offset % BLOCK + len - 1) / BLOCK as int + 1
    }
}

/// The upper bound of what `change` takes.
pub fn takes(change: Takes) -> (result: Disk)
    ensures
        change matches Takes::Write { offset, len } ==> result.inodes == 0 && result.blocks >= touched(
            offset,
            len,
        ) && (len > 0 ==> result.blocks > touched(offset, len)),
        change is File ==> result == (Disk { blocks: NAME_BLOCKS, inodes: 1 }),
        change is Folder || change is Symlink ==> result == (Disk {
            blocks: (NAME_BLOCKS + 1) as u64,
            inodes: 1,
        }),
        change is Name ==> result == (Disk { blocks: NAME_BLOCKS, inodes: 0 }),
        change is Nothing ==> result == (Disk { blocks: 0, inodes: 0 }),
{
    let (blocks, inodes) = match change {
        Takes::Nothing => (0, 0),
        Takes::Write { offset, len } => if len == 0 {
            (0, 0)
        } else {
            let touched = (len - 1) / BLOCK + ((len - 1) % BLOCK + offset % BLOCK) / BLOCK + 1;
            (touched + touched / EXTENT + 1, 0)
        },
        Takes::File => (NAME_BLOCKS, 1),
        Takes::Folder | Takes::Symlink => (NAME_BLOCKS + 1, 1),
        Takes::Name => (NAME_BLOCKS, 0),
    };
    Disk { blocks, inodes }
}

/// What is left of the room of one grant.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Promise {
    /// The grant.
    pub number: GrantId,
    /// What no change of its holder's log has taken yet.
    pub left: Disk,
}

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

/// What is left to grant `number`: all of a share where nothing says less,
/// as after a table read back without it.
pub open spec fn left(rooms: Seq<Promise>, number: GrantId) -> Disk
    decreases rooms.len(),
{
    if rooms.len() == 0 {
        SHARE
    } else if rooms[0].number == number {
        rooms[0].left
    } else {
        left(rooms.drop_first(), number)
    }
}

/// What is left to grant `number`, as [`left`] says.
pub fn left_of(rooms: &Vec<Promise>, number: GrantId) -> (result: Disk)
    ensures
        result == left(rooms@, number),
{
    let mut i: usize = 0;
    assert(rooms@.skip(0) =~= rooms@);
    while i < rooms.len()
        invariant
            i <= rooms@.len(),
            left(rooms@, number) == left(rooms@.skip(i as int), number),
        decreases rooms@.len() - i,
    {
        assert(rooms@.skip(i as int).drop_first() =~= rooms@.skip(i + 1));
        if rooms[i].number.0 == number.0 {
            return rooms[i].left;
        }
        i += 1;
    }
    SHARE
}

/// Some row of `rooms` is of grant `number`.
pub open spec fn lists(rooms: Seq<Promise>, number: GrantId) -> bool {
    exists|i: int| 0 <= i < rooms.len() && (#[trigger] rooms[i]).number == number
}

/// What `rooms` lists for grant `number`, if it has a row for it.
fn listed_for(rooms: &Vec<Promise>, number: GrantId) -> (result: Option<Disk>)
    ensures
        result is Some <==> lists(rooms@, number),
        result matches Some(room) ==> room == left(rooms@, number),
{
    let mut i: usize = 0;
    assert(rooms@.skip(0) =~= rooms@);
    while i < rooms.len()
        invariant
            i <= rooms@.len(),
            left(rooms@, number) == left(rooms@.skip(i as int), number),
            forall|k: int| 0 <= k < i ==> (#[trigger] rooms@[k]).number != number,
        decreases rooms@.len() - i,
    {
        assert(rooms@.skip(i as int).drop_first() =~= rooms@.skip(i + 1));
        if rooms[i].number.0 == number.0 {
            assert(rooms@[i as int].number == number);
            return Some(rooms[i].left);
        }
        i += 1;
    }
    None
}

/// The server's rule at a restart: the room an owner's mark lists for a grant
/// is the one taken, however old the table's figure; a grant the mark does not
/// list keeps the table's.
pub fn rooms_reloaded(table: &Vec<Promise>, listed: &Vec<Promise>) -> (result: Vec<Promise>)
    ensures
        result@.len() == table@.len(),
        forall|i: int|
            0 <= i < table@.len() ==> {
                let number = (#[trigger] table@[i]).number;
                result@[i].number == number && result@[i].left == (if lists(listed@, number) {
                    left(listed@, number)
                } else {
                    table@[i].left
                })
            },
{
    let mut result: Vec<Promise> = Vec::new();
    let mut i: usize = 0;
    while i < table.len()
        invariant
            i <= table@.len(),
            result@.len() == i,
            forall|k: int|
                0 <= k < i ==> {
                    let number = (#[trigger] table@[k]).number;
                    result@[k].number == number && result@[k].left == (if lists(listed@, number) {
                        left(listed@, number)
                    } else {
                        table@[k].left
                    })
                },
        decreases table@.len() - i,
    {
        let number = table[i].number;
        let room = match listed_for(listed, number) {
            Some(room) => room,
            None => table[i].left,
        };
        result.push(Promise { number, left: room });
        i += 1;
    }
    result
}

/// A restart would give the grant of `now` less than it has.
pub open spec fn short_of(listed: Seq<Promise>, now: Promise) -> bool {
    !lists(listed, now.number) || now.left.blocks > left(listed, now.number).blocks
        || now.left.inodes > left(listed, now.number).inodes
}

/// Whether a mark listing `listed` must be written again before a holder is
/// told of `now`: some grant has more than a restart would give it.
pub fn raised(listed: &Vec<Promise>, now: &Vec<Promise>) -> (result: bool)
    ensures
        result <==> exists|i: int| 0 <= i < now@.len() && short_of(listed@, #[trigger] now@[i]),
{
    let mut i: usize = 0;
    while i < now.len()
        invariant
            i <= now@.len(),
            forall|k: int| 0 <= k < i ==> !short_of(listed@, #[trigger] now@[k]),
        decreases now@.len() - i,
    {
        let short = match listed_for(listed, now[i].number) {
            Some(was) => now[i].left.blocks > was.blocks || now[i].left.inodes > was.inodes,
            None => true,
        };
        if short {
            assert(short_of(listed@, now@[i as int]));
            return true;
        }
        i += 1;
    }
    false
}

/// All that is kept for `grants`, those of `but` left out.
pub open spec fn kept_for(grants: Seq<Grant>, rooms: Seq<Promise>, but: Option<OwnerId>) -> (int, int)
    decreases grants.len(),
{
    if grants.len() == 0 {
        (0, 0)
    } else {
        let before = kept_for(grants.drop_last(), rooms, but);
        if but == Some(grants.last().owner) {
            before
        } else {
            let room = left(rooms, grants.last().number);
            (before.0 + room.blocks, before.1 + room.inodes)
        }
    }
}

pub open spec fn capped(n: int) -> u64 {
    if n > u64::MAX {
        u64::MAX
    } else {
        n as u64
    }
}

/// What the volume keeps for `grants`, which no plain request may take.
pub fn promised(grants: &Vec<Grant>, rooms: &Vec<Promise>, but: Option<OwnerId>) -> (result: Disk)
    ensures
        result.blocks == capped(kept_for(grants@, rooms@, but).0),
        result.inodes == capped(kept_for(grants@, rooms@, but).1),
{
    let mut sum = Disk { blocks: 0, inodes: 0 };
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            sum.blocks == capped(kept_for(grants@.take(i as int), rooms@, but).0),
            sum.inodes == capped(kept_for(grants@.take(i as int), rooms@, but).1),
            kept_for(grants@.take(i as int), rooms@, but).0 >= 0,
            kept_for(grants@.take(i as int), rooms@, but).1 >= 0,
        decreases grants@.len() - i,
    {
        assert(grants@.take(i + 1).drop_last() =~= grants@.take(i as int));
        let skipped = match but {
            Some(owner) => grants[i].owner.0 == owner.0,
            None => false,
        };
        if !skipped {
            let room = left_of(rooms, grants[i].number);
            sum = Disk {
                blocks: sum.blocks.saturating_add(room.blocks),
                inodes: sum.inodes.saturating_add(room.inodes),
            };
        }
        i += 1;
    }
    assert(grants@.take(i as int) =~= grants@);
    sum
}

/// All that is kept for `client`'s grants.
pub open spec fn kept_by(grants: Seq<Grant>, rooms: Seq<Promise>, client: Principal) -> (int, int)
    decreases grants.len(),
{
    if grants.len() == 0 {
        (0, 0)
    } else {
        let before = kept_by(grants.drop_last(), rooms, client);
        if grants.last().principal == client {
            let room = left(rooms, grants.last().number);
            (before.0 + room.blocks, before.1 + room.inodes)
        } else {
            before
        }
    }
}

/// What the volume keeps for `client`'s grants.
pub fn promised_to(grants: &Vec<Grant>, rooms: &Vec<Promise>, client: Principal) -> (result: Disk)
    ensures
        result.blocks == capped(kept_by(grants@, rooms@, client).0),
        result.inodes == capped(kept_by(grants@, rooms@, client).1),
{
    let mut sum = Disk { blocks: 0, inodes: 0 };
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            sum.blocks == capped(kept_by(grants@.take(i as int), rooms@, client).0),
            sum.inodes == capped(kept_by(grants@.take(i as int), rooms@, client).1),
            kept_by(grants@.take(i as int), rooms@, client).0 >= 0,
            kept_by(grants@.take(i as int), rooms@, client).1 >= 0,
        decreases grants@.len() - i,
    {
        assert(grants@.take(i + 1).drop_last() =~= grants@.take(i as int));
        if grants[i].principal.0 == client.0 {
            let room = left_of(rooms, grants[i].number);
            sum = Disk {
                blocks: sum.blocks.saturating_add(room.blocks),
                inodes: sum.inodes.saturating_add(room.inodes),
            };
        }
        i += 1;
    }
    assert(grants@.take(i as int) =~= grants@);
    sum
}

pub open spec fn less(a: int, b: int) -> int {
    if a > b {
        a - b
    } else {
        0
    }
}

pub open spec fn least_of(a: int, b: int) -> int {
    if a < b {
        a
    } else {
        b
    }
}

/// Whether what one client may still have kept, of a volume with `free`, is
/// too little for a grant: all its grants together keep at most half.
pub open spec fn half_spent(free: Disk, own: Disk) -> bool {
    less(free.blocks as int / 2, own.blocks as int) < LEAST.blocks || less(
        free.inodes as int / 2,
        own.inodes as int,
    ) < LEAST.inodes
}

/// [`half_spent`], decided.
pub fn client_spent(free: Disk, own: Disk) -> (result: bool)
    ensures
        result == half_spent(free, own),
{
    (free.blocks / 2).saturating_sub(own.blocks) < LEAST.blocks || (free.inodes / 2).saturating_sub(
        own.inodes,
    ) < LEAST.inodes
}

/// The room a new grant is given out of `free`, of which `promised` is kept
/// already, `own` of that for the asker's client. At most half of what is free
/// and not promised, so that the rest of a short volume stays everybody's; and
/// no more than leaves the client's grants keeping half of what is free, so
/// that the other clients are still offered theirs. None where that is less
/// than [`LEAST`].
pub fn offer(free: Disk, promised: Disk, own: Disk) -> (result: Option<Disk>)
    ensures
        result matches Some(room) ==> room.blocks == least_of(
            least_of(less(free.blocks as int, promised.blocks as int) / 2, SHARE.blocks as int),
            less(free.blocks as int / 2, own.blocks as int),
        ) && room.inodes == least_of(
            least_of(less(free.inodes as int, promised.inodes as int) / 2, SHARE.inodes as int),
            less(free.inodes as int / 2, own.inodes as int),
        ) && room.blocks >= LEAST.blocks && room.inodes >= LEAST.inodes,
        result is None ==> half_spent(free, own) || less(
            free.blocks as int,
            promised.blocks as int,
        ) / 2 < LEAST.blocks || less(free.inodes as int, promised.inodes as int) / 2
            < LEAST.inodes,
{
    let blocks = free.blocks.saturating_sub(promised.blocks) / 2;
    let inodes = free.inodes.saturating_sub(promised.inodes) / 2;
    let mine = (free.blocks / 2).saturating_sub(own.blocks);
    let mine_inodes = (free.inodes / 2).saturating_sub(own.inodes);
    let blocks = if blocks < mine { blocks } else { mine };
    let inodes = if inodes < mine_inodes { inodes } else { mine_inodes };
    let room = Disk {
        blocks: if blocks < SHARE.blocks { blocks } else { SHARE.blocks },
        inodes: if inodes < SHARE.inodes { inodes } else { SHARE.inodes },
    };
    if room.blocks < LEAST.blocks || room.inodes < LEAST.inodes {
        None
    } else {
        Some(room)
    }
}

/// A row for each grant and no other, with `took` gone from what is left to
/// grant `from`.
pub fn spent(grants: &Vec<Grant>, rooms: &Vec<Promise>, from: GrantId, took: Disk) -> (result: Vec<
    Promise,
>)
    ensures
        result@.len() == grants@.len(),
        forall|i: int|
            0 <= i < grants@.len() ==> {
                let number = (#[trigger] grants@[i]).number;
                let had = left(rooms@, number);
                result@[i].number == number && result@[i].left.blocks == (if number == from {
                    less(had.blocks as int, took.blocks as int)
                } else {
                    had.blocks as int
                }) && result@[i].left.inodes == (if number == from {
                    less(had.inodes as int, took.inodes as int)
                } else {
                    had.inodes as int
                })
            },
{
    let mut result: Vec<Promise> = Vec::new();
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            result@.len() == i,
            forall|k: int|
                0 <= k < i ==> {
                    let number = (#[trigger] grants@[k]).number;
                    let had = left(rooms@, number);
                    result@[k].number == number && result@[k].left.blocks == (if number == from {
                        less(had.blocks as int, took.blocks as int)
                    } else {
                        had.blocks as int
                    }) && result@[k].left.inodes == (if number == from {
                        less(had.inodes as int, took.inodes as int)
                    } else {
                        had.inodes as int
                    })
                },
        decreases grants@.len() - i,
    {
        let number = grants[i].number;
        let mut room = left_of(rooms, number);
        if number.0 == from.0 {
            room = Disk {
                blocks: room.blocks.saturating_sub(took.blocks),
                inodes: room.inodes.saturating_sub(took.inodes),
            };
        }
        result.push(Promise { number, left: room });
        i += 1;
    }
    result
}

/// What a top-up adds to a grant that has `had` left of a `share`: up to the
/// share, at most half of what is free and not `kept`, and no more than leaves
/// its client's grants, which keep `own`, keeping half of what is free.
pub open spec fn added(had: int, share: int, free: int, kept: int, own: int) -> int {
    least_of(less(share, had), least_of(less(free, kept) / 2, less(free / 2, own)))
}

fn smallest(a: u64, b: u64, c: u64) -> (result: u64)
    ensures
        result == least_of(a as int, least_of(b as int, c as int)),
{
    let b = if b < c { b } else { c };
    if a < b {
        a
    } else {
        b
    }
}

fn named(list: &Vec<GrantId>, number: GrantId) -> (result: bool)
    ensures
        result == list@.contains(number),
{
    let mut i: usize = 0;
    while i < list.len()
        invariant
            i <= list@.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] list@[k] != number,
        decreases list@.len() - i,
    {
        if list[i].0 == number.0 {
            assert(list@[i as int] == number);
            return true;
        }
        i += 1;
    }
    false
}

/// A row for each grant and no other, with what was spent of grant `number`
/// set aside for it again out of `free`, as far as [`added`] allows: the space
/// its holder may spend is kept before the holder hears of it. Nothing is
/// added to a grant that is wanted back.
pub fn topped(
    grants: &Vec<Grant>,
    rooms: &Vec<Promise>,
    recalled: &Vec<GrantId>,
    number: GrantId,
    free: Disk,
) -> (result: Vec<Promise>)
    ensures
        result@.len() == grants@.len(),
        forall|i: int|
            0 <= i < grants@.len() ==> {
                let grant = #[trigger] grants@[i];
                let had = left(rooms@, grant.number);
                let kept = kept_for(grants@, rooms@, None);
                let own = kept_by(grants@, rooms@, grant.principal);
                let due = grant.number == number && !recalled@.contains(number);
                result@[i].number == grant.number && result@[i].left.blocks == had.blocks + (if due {
                    added(
                        had.blocks as int,
                        SHARE.blocks as int,
                        free.blocks as int,
                        capped(kept.0) as int,
                        capped(own.0) as int,
                    )
                } else {
                    0int
                }) && result@[i].left.inodes == had.inodes + (if due {
                    added(
                        had.inodes as int,
                        SHARE.inodes as int,
                        free.inodes as int,
                        capped(kept.1) as int,
                        capped(own.1) as int,
                    )
                } else {
                    0int
                })
            },
{
    let kept = promised(grants, rooms, None);
    let back = named(recalled, number);
    let mut result: Vec<Promise> = Vec::new();
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            back == recalled@.contains(number),
            kept.blocks == capped(kept_for(grants@, rooms@, None).0),
            kept.inodes == capped(kept_for(grants@, rooms@, None).1),
            result@.len() == i,
            forall|k: int|
                0 <= k < i ==> {
                    let grant = #[trigger] grants@[k];
                    let had = left(rooms@, grant.number);
                    let all = kept_for(grants@, rooms@, None);
                    let own = kept_by(grants@, rooms@, grant.principal);
                    let due = grant.number == number && !recalled@.contains(number);
                    result@[k].number == grant.number && result@[k].left.blocks == had.blocks + (if due {
                        added(
                            had.blocks as int,
                            SHARE.blocks as int,
                            free.blocks as int,
                            capped(all.0) as int,
                            capped(own.0) as int,
                        )
                    } else {
                        0int
                    }) && result@[k].left.inodes == had.inodes + (if due {
                        added(
                            had.inodes as int,
                            SHARE.inodes as int,
                            free.inodes as int,
                            capped(all.1) as int,
                            capped(own.1) as int,
                        )
                    } else {
                        0int
                    })
                },
        decreases grants@.len() - i,
    {
        let at = grants[i].number;
        let mut room = left_of(rooms, at);
        if at.0 == number.0 && !back {
            let own = promised_to(grants, rooms, grants[i].principal);
            let blocks = smallest(
                SHARE.blocks.saturating_sub(room.blocks),
                free.blocks.saturating_sub(kept.blocks) / 2,
                (free.blocks / 2).saturating_sub(own.blocks),
            );
            let inodes = smallest(
                SHARE.inodes.saturating_sub(room.inodes),
                free.inodes.saturating_sub(kept.inodes) / 2,
                (free.inodes / 2).saturating_sub(own.inodes),
            );
            room = Disk { blocks: room.blocks + blocks, inodes: room.inodes + inodes };
        }
        result.push(Promise { number: at, left: room });
        i += 1;
    }
    result
}

/// Whether so much of a grant's room is spent that it is worth setting aside
/// again: that is a write of the table.
pub fn low(left: Disk) -> bool {
    left.blocks < SHARE.blocks / 2 || left.inodes < SHARE.inodes / 2
}

/// What becomes of a plain request that takes of the volume while room is kept.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Plain {
    /// What is free holds it beside what is kept.
    Runs,
    /// Only what is kept is in the way: grants are taken back and it is asked
    /// again.
    Waits,
    /// The volume has no room for it, whatever is taken back.
    Full,
}

/// `free` holds `need` beside `kept` and the server's [`OWN`].
pub open spec fn fits(free: Disk, kept: Disk, need: Disk) -> bool {
    &&& free.blocks >= kept.blocks + need.blocks + OWN.blocks
    &&& free.inodes >= kept.inodes + need.inodes + OWN.inodes
}

fn holds(free: u64, kept: u64, need: u64, own: u64) -> (result: bool)
    ensures
        result == (free >= kept + need + own),
{
    free >= kept && free - kept >= need && free - kept - need >= own
}

/// "No space" is said only of a volume that is full.
pub fn plain(free: Disk, kept: Disk, need: Disk) -> (result: Plain)
    ensures
        result is Runs <==> fits(free, kept, need),
        result is Waits <==> !fits(free, kept, need) && fits(free, Disk { blocks: 0, inodes: 0 }, need),
        result is Full <==> !fits(free, Disk { blocks: 0, inodes: 0 }, need),
{
    if holds(free.blocks, kept.blocks, need.blocks, OWN.blocks) && holds(
        free.inodes,
        kept.inodes,
        need.inodes,
        OWN.inodes,
    ) {
        Plain::Runs
    } else if holds(free.blocks, 0, need.blocks, OWN.blocks) && holds(
        free.inodes,
        0,
        need.inodes,
        OWN.inodes,
    ) {
        Plain::Waits
    } else {
        Plain::Full
    }
}

}
