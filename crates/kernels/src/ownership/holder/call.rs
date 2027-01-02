//! A program's call: answered here, or not yet, or at the server.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use crate::ownership::room::{Disk, Takes, takes};
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::has_crossing;
use super::locks::{lock_at, unlocked};
#[cfg(verus_keep_ghost)]
use super::log;
use super::{Cause, Clock, Crossing, Entry, Held, Holder, Lock, Node, Room, is_covered, log_end};
#[cfg(verus_keep_ghost)]
use super::{covered, crossed_by, end, enough, holds_back, inv, same_held};
#[cfg(verus_keep_ghost)]
use crate::ownership::NodeId;
#[cfg(verus_keep_ghost)]
use crate::ownership::covers;
#[cfg(verus_keep_ghost)]
use crate::ownership::overlapping;
use crate::ownership::{CrossId, GrantId, LockId, Position};
use crate::ownership::{Millis, overlaps};
use alloc::vec;

verus! {

/// The most requests a holder has at the server beside its log.
pub const CROSSINGS: usize = 64;

/// What a program asks for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Kind {
    Read,
    /// A change inside the holder's grants: `bytes` of data its log keeps,
    /// and what it takes of the volume. `keeps`: it deletes a file that is
    /// open, which the server then keeps.
    Change { bytes: u64, takes: Takes, keeps: bool },
    /// An open of a file, which the server sets aside room for.
    Open,
    /// A byte-range or whole-file lock, named by the holder. Every further
    /// lock under a name already listed is asked the same way: what a holder
    /// locks changes only while the server is not being given it.
    Lock { id: LockId },
    /// Let such a lock go; `keeps`: only part of what the name covers, so it
    /// stays listed.
    Unlock { id: LockId, keeps: bool },
    /// A change that is not an entry: it reaches outside the grants, or the
    /// log has no word for it.
    Outside,
}

/// What a call is to the writes the guest kernel still holds. Its programs
/// were told of those: they were stored in a mapped page.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WriteBack {
    /// None of them: a call of a program, which waits while its grant goes
    /// back.
    Apart,
    /// One of them, written back.
    Back,
    /// A change of length, for which the kernel holds the file's write backs.
    Held,
}

/// One call.
#[derive(Debug)]
pub struct Call {
    /// The program's request number: a request at the server is known by it.
    pub id: CrossId,
    /// Every name of the object, after the change for a change. A folder has
    /// one. A rename or link also gives the names it makes.
    pub names: Vec<Node>,
    /// How many names the file system says it has.
    pub links: u64,
    /// The grant it was opened under, for a file left with no name.
    pub opened: Option<GrantId>,
    pub kind: Kind,
    /// Unless [`WriteBack::Apart`], it is answered under a grant that is being
    /// taken back.
    pub write_back: WriteBack,
}

/// What to do with it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Answer {
    /// Answered here.
    Local,
    /// Send it to the server once the server holds `upto` changes durably,
    /// without asking again, and say [`super::Event::Crossed`] when it is
    /// done.
    After { upto: Position, id: CrossId },
    /// Ask again once a grant has been given back, a request is done, the
    /// holder has rejoined or the platform has said what it woke as.
    Wait,
    /// Send it to the server, as plain NFS does.
    Server,
}

/// What the grants say about one object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Claim {
    /// Every name is under a fresh grant; the change is logged under this one.
    Alone { number: GrantId },
    /// Every name is under one grant, which is being taken back, and the
    /// lease is fresh.
    Back { number: GrantId },
    /// Every name is under a grant, but the lease is not fresh.
    Busy,
    /// Some name is not held.
    Elsewhere,
}

fn covering(grants: &Vec<Held>, node: &Node) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len() && crate::ownership::covers(
            grants@[i as int].node@,
            node@,
        ),
        found is None ==> forall|k: int|
            0 <= k < grants@.len() ==> !crate::ownership::covers((#[trigger] grants@[k]).node@, node@),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int|
                0 <= k < i ==> !crate::ownership::covers((#[trigger] grants@[k]).node@, node@),
        decreases grants.len() - i,
    {
        if is_covered(&grants[i].node, node) {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(super) fn held(grants: &Vec<Held>, number: GrantId) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len() && grants@[i as int].number == number && forall|
            k: int,
        | 0 <= k < i ==> (#[trigger] grants@[k]).number != number,
        found is None ==> forall|k: int|
            0 <= k < grants@.len() ==> (#[trigger] grants@[k]).number != number,
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] grants@[k]).number != number,
        decreases grants.len() - i,
    {
        if grants[i].number.0 == number.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// A grant is over `node`, taken back or not.
pub open spec fn held_over(grants: Seq<Held>, node: Seq<NodeId>) -> bool {
    exists|i: int| 0 <= i < grants.len() && crate::ownership::covers((#[trigger] grants[i]).node@, node)
}

/// The grant `number` is over `node`.
pub open spec fn under_grant(grants: Seq<Held>, number: GrantId, node: Seq<NodeId>) -> bool {
    exists|i: int|
        0 <= i < grants.len() && (#[trigger] grants[i]).number == number && crate::ownership::covers(
            grants[i].node@,
            node,
        )
}

fn claim(grants: &Vec<Held>, names: &Vec<Node>, links: u64, opened: Option<GrantId>, fresh: bool) -> (result:
    Claim)
    ensures
        result is Alone ==> fresh && names@.len() >= links && forall|k: int|
            0 <= k < names@.len() ==> covered(grants@, (#[trigger] names@[k])@),
        result matches Claim::Back { number } ==> fresh && names@.len() >= links && forall|k: int|
            0 <= k < names@.len() ==> held_over(grants@, (#[trigger] names@[k])@)
                && under_grant(grants@, number, names@[k]@),
        // One name under the only grant is this holder's, whether it is being
        // taken back or not.
        fresh && names@.len() == 1 && links == 1 && grants@.len() == 1
            && crate::ownership::covers(grants@[0].node@, names@[0]@) ==> result == (if grants@[0].recalled is None {
            Claim::Alone { number: grants@[0].number }
        } else {
            Claim::Back { number: grants@[0].number }
        }),
        // A change is logged under one grant, and the server applies it with
        // that grant alone.
        result matches Claim::Alone { number } ==> forall|k: int|
            0 <= k < names@.len() ==> under_grant(grants@, number, (#[trigger] names@[k])@),
{
    // No name left: what it was opened under still covers it.
    if links == 0 && names.len() == 0 {
        let Some(number) = opened else {
            return Claim::Elsewhere;
        };
        let Some(i) = held(grants, number) else {
            return Claim::Elsewhere;
        };
        return if !fresh {
            Claim::Busy
        } else if grants[i].recalled.is_some() {
            proof {
                assert(names@.len() == 0);
            }
            Claim::Back { number }
        } else {
            Claim::Alone { number }
        };
    }
    if names.len() == 0 || (names.len() as u64) < links {
        return Claim::Elsewhere;
    }
    let mut number = GrantId(0);
    let mut back = false;
    let mut k: usize = 0;
    while k < names.len()
        invariant
            k <= names.len(),
            !back ==> forall|j: int| 0 <= j < k ==> covered(grants@, (#[trigger] names@[j])@),
            forall|j: int| 0 <= j < k ==> held_over(grants@, (#[trigger] names@[j])@),
            names@.len() == 1 && grants@.len() == 1 && k == 1 ==> number == grants@[0].number
                && back == grants@[0].recalled is Some,
            k == 0 ==> !back,
            forall|j: int| 0 <= j < k ==> under_grant(grants@, number, (#[trigger] names@[j])@),
        decreases names.len() - k,
    {
        let Some(i) = covering(grants, &names[k]) else {
            return Claim::Elsewhere;
        };
        if k > 0 && grants[i].number.0 != number.0 {
            return Claim::Elsewhere;
        }
        if grants[i].recalled.is_some() {
            back = true;
        } else {
            assert(covered(grants@, names@[k as int]@));
        }
        assert(held_over(grants@, names@[k as int]@));
        number = grants[i].number;
        assert(under_grant(grants@, number, names@[k as int]@));
        k += 1;
    }
    if !fresh {
        Claim::Busy
    } else if back {
        Claim::Back { number }
    } else {
        Claim::Alone { number }
    }
}

/// Whether a request about `theirs` holds back a call on `mine`.
fn blocks(theirs: &Vec<Node>, mine: &Vec<Node>, reads: bool) -> (result: bool)
    ensures
        result == holds_back(theirs@, mine@, reads),
{
    let mut i: usize = 0;
    while i < theirs.len()
        invariant
            i <= theirs.len(),
            forall|x: int, y: int|
                0 <= x < i && 0 <= y < mine@.len() ==> !(crate::ownership::covers(
                    (#[trigger] theirs@[x])@,
                    (#[trigger] mine@[y])@,
                ) || (!reads && crate::ownership::covers(mine@[y]@, theirs@[x]@))),
        decreases theirs.len() - i,
    {
        let mut j: usize = 0;
        while j < mine.len()
            invariant
                i < theirs.len(),
                j <= mine.len(),
                forall|y: int|
                    0 <= y < j ==> !(crate::ownership::covers(theirs@[i as int]@, (#[trigger] mine@[y])@)
                        || (!reads && crate::ownership::covers(mine@[y]@, theirs@[i as int]@))),
            decreases mine.len() - j,
        {
            if is_covered(&theirs[i], &mine[j]) || (!reads && is_covered(&mine[j], &theirs[i])) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

fn blocked(crossings: &Vec<Crossing>, names: &Vec<Node>, reads: bool) -> (result: bool)
    ensures
        result == crossed_by(crossings@, names@, reads),
{
    let mut i: usize = 0;
    while i < crossings.len()
        invariant
            i <= crossings.len(),
            forall|k: int| 0 <= k < i ==> !holds_back((#[trigger] crossings@[k]).names@, names@, reads),
        decreases crossings.len() - i,
    {
        if blocks(&crossings[i].names, names, reads) {
            return true;
        }
        i += 1;
    }
    false
}

/// Some request at the server is about something at, above or below `node`.
pub open spec fn runs_under(crossings: Seq<Crossing>, node: Seq<NodeId>) -> bool {
    exists|i: int, x: int|
        0 <= i < crossings.len() && 0 <= x < crossings[i].names@.len() && overlapping(
            (#[trigger] crossings[i].names@[x])@,
            node,
        )
}

/// Whether a request of ours at the server is about something at, above or
/// below `node`. It may have been sent before the grant over `node` was given,
/// and not have run: what is read of `node` meanwhile may be from before it, so
/// it is not kept as what the grant holds.
pub fn changing(h: &Holder, node: &Node) -> (result: bool)
    ensures
        result == runs_under(h.crossings@, node@),
{
    under(&h.crossings, node)
}

pub(super) fn under(crossings: &Vec<Crossing>, node: &Node) -> (result: bool)
    ensures
        result == runs_under(crossings@, node@),
{
    let mut i: usize = 0;
    while i < crossings.len()
        invariant
            i <= crossings.len(),
            forall|k: int, x: int|
                0 <= k < i && 0 <= x < crossings@[k].names@.len() ==> !overlapping(
                    (#[trigger] crossings@[k].names@[x])@,
                    node@,
                ),
        decreases crossings.len() - i,
    {
        let names = &crossings[i].names;
        let mut x: usize = 0;
        while x < names.len()
            invariant
                i < crossings.len(),
                names@ == crossings@[i as int].names@,
                x <= names.len(),
                forall|y: int| 0 <= y < x ==> !overlapping((#[trigger] names@[y])@, node@),
            decreases names.len() - x,
        {
            if overlaps(&names[x], node) {
                assert(overlapping(crossings@[i as int].names@[x as int]@, node@));
                return true;
            }
            x += 1;
        }
        i += 1;
    }
    false
}

/// Whether some grant is going back.
pub(super) fn going_back(grants: &Vec<Held>) -> bool {
    let mut i: usize = 0;
    while i < grants.len()
        decreases grants.len() - i,
    {
        if grants[i].recalled.is_some() {
            return true;
        }
        i += 1;
    }
    false
}

/// What one call of this kind uses up.
fn cost(kind: Kind) -> (result: Room)
    ensures
        result.opens == if kind is Open {
            1u64
        } else {
            0u64
        },
        kind is Read || kind is Unlock || kind is Outside ==> result == (Room {
            opens: 0,
            locks: 0,
            blocks: 0,
            inodes: 0,
        }),
{
    match kind {
        Kind::Change { takes: change, .. } => {
            let disk = takes(change);
            Room { opens: 0, locks: 0, blocks: disk.blocks, inodes: disk.inodes }
        },
        Kind::Open => Room { opens: 1, locks: 0, blocks: 0, inodes: 0 },
        Kind::Lock { id: _ } => Room { opens: 0, locks: 1, blocks: 0, inodes: 0 },
        _ => Room { opens: 0, locks: 0, blocks: 0, inodes: 0 },
    }
}

/// Take `cost` of grant `at`, if it has it: a place for an open until it is
/// closed, the rest for good.
fn spend(h: Holder, at: usize, cost: Room) -> (result: (Holder, bool))
    requires
        inv(h),
        at < h.grants@.len(),
    ensures
        result.0.carried == h.carried,
        inv(result.0),
        result.1 == enough(h.grants@[at as int], cost),
        result.1 ==> result.0.grants@[at as int].opens == h.grants@[at as int].opens + cost.opens
            && result.0.grants@[at as int].room.opens == h.grants@[at as int].room.opens
            && result.0.grants@[at as int].room.blocks + cost.blocks
            == h.grants@[at as int].room.blocks && result.0.grants@[at as int].room.inodes
            + cost.inodes == h.grants@[at as int].room.inodes
            && forall|i: int| 0 <= i < h.grants@.len() && i != at ==> #[trigger] result.0.grants@[i] == h.grants@[i],
        !result.1 ==> result.0 == h,
        same_held(result.0.grants@, h.grants@),
        result.0 == (Holder { grants: result.0.grants, ..h }),
        forall|node: Seq<super::super::NodeId>|
            covered(h.grants@, node) ==> #[trigger] covered(result.0.grants@, node),
{
    let have = h.grants[at].room;
    let taken = h.grants[at].opens;
    if taken > have.opens || cost.opens > have.opens - taken || cost.locks > have.locks
        || cost.blocks > have.blocks || cost.inodes > have.inodes {
        return (h, false);
    }
    let room = Room {
        opens: have.opens,
        locks: have.locks - cost.locks,
        blocks: have.blocks - cost.blocks,
        inodes: have.inodes - cost.inodes,
    };
    let ghost before = h.grants@;
    let mut h = h;
    let mut grant = h.grants.remove(at);
    grant.room = room;
    grant.opens = taken + cost.opens;
    h.grants.insert(at, grant);
    assert(h.grants@ =~= before.update(at as int, grant));
    assert forall|node: Seq<super::super::NodeId>| covered(before, node) implies #[trigger] covered(
        h.grants@,
        node,
    ) by {
        let i = choose|i: int|
            0 <= i < before.len() && covers((#[trigger] before[i]).node@, node) && before[i].recalled is None;
        assert(h.grants@[i].node == before[i].node);
    }
    (h, true)
}

/// Give back every grant over either end of a request before it goes: it must
/// not run beside changes logged under one of them. `behind`: the request is a
/// write back, or holds some back, so no write back can be waited for.
fn give_up(h: Holder, names: &Vec<Node>, behind: bool, cause: Cause, now: Millis) -> (result: (
    Holder,
    bool,
))
    requires
        inv(h),
    ensures
        result.0.carried == h.carried,
        inv(result.0),
        result.0 == (Holder { grants: result.0.grants, given: result.0.given, ..h }),
        same_held(result.0.grants@, h.grants@),
        !result.1 ==> result.0.grants@ == h.grants@,
        forall|i: int| 0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).opens == h.grants@[i].opens,
        forall|i: int| 0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).room == h.grants@[i].room,
        // Every grant in its way goes back, and then no write back is waited
        // for if `behind`.
        forall|i: int|
            0 <= i < h.grants@.len() && holds_back(seq![(#[trigger] h.grants@[i]).node], names@, false)
                ==> result.1 && result.0.grants@[i].recalled is Some && (behind
                ==> result.0.grants@[i].drained),
{
    let ghost before = h.grants@;
    let mut h = h;
    let ghost start = h;
    let mut any = false;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            inv(h),
            h == (Holder { grants: h.grants, given: h.given, ..start }),
            same_held(h.grants@, before),
            forall|k: int| 0 <= k < before.len() ==> (#[trigger] h.grants@[k]).opens == before[k].opens,
            forall|k: int| 0 <= k < before.len() ==> (#[trigger] h.grants@[k]).room == before[k].room,
            !any ==> h.grants@ == before,
            forall|k: int| i <= k < before.len() ==> #[trigger] h.grants@[k] == before[k],
            forall|k: int|
                0 <= k < i && holds_back(seq![(#[trigger] before[k]).node], names@, false) ==> any
                    && h.grants@[k].recalled is Some && (behind ==> h.grants@[k].drained),
        decreases h.grants.len() - i,
    {
        let node = vec![h.grants[i].node.clone()];
        assert(node@.len() == 1 && node@[0]@ =~= before[i as int].node@);
        proof {
            let one = seq![before[i as int].node];
            if holds_back(one, names@, false) {
                let (x, y) = choose|x: int, y: int|
                    0 <= x < one.len() && 0 <= y < names@.len() && (crate::ownership::covers(
                        (#[trigger] one[x])@,
                        (#[trigger] names@[y])@,
                    ) || (!false && crate::ownership::covers(names@[y]@, one[x]@)));
                assert(one[x]@ == node@[0]@);
                assert(holds_back(node@, names@, false));
            }
        }
        if blocks(&node, names, false) {
            any = true;
            let first = h.grants[i].recalled.is_none();
            let ghost was = h.grants@;
            let mut grant = h.grants.remove(i);
            if first {
                grant.recalled = Some(now);
                h.given = h.given.count(cause);
            }
            if behind {
                grant.drained = true;
            }
            h.grants.insert(i, grant);
            assert(h.grants@ =~= was.update(i as int, grant));
        }
        i += 1;
    }
    (h, any)
}

/// Where the request `id` is among those at the server.
fn crossing_of(crossings: &Vec<Crossing>, id: CrossId) -> (result: Option<usize>)
    ensures
        result matches Some(i) ==> i < crossings@.len() && crossings@[i as int].id == id,
        result is None ==> !has_crossing(crossings@, id),
{
    let mut i: usize = 0;
    while i < crossings.len()
        invariant
            i <= crossings@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] crossings@[k]).id != id,
        decreases crossings@.len() - i,
    {
        if crossings[i].id.0 == id.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// To the server, after the log as it stands, holding what it names until it
/// is done.
fn cross(h: Holder, id: CrossId, names: Vec<Node>, behind: bool, cause: Cause, now: Millis) -> (result: (
    Holder,
    Answer,
))
    requires
        inv(h),
        !has_crossing(h.crossings@, id),
    ensures
        result.0.carried == h.carried,
        result.0.losses == h.losses,
        inv(result.0),
        result.1 is Wait ==> result.0.crossings == h.crossings,
        result.1 matches Answer::After { upto, id: named } ==> named == id && upto.0 == end(h)
            && result.0.crossings@ == h.crossings@.push(Crossing { id, upto, names }),
        result.1 is Wait || result.1 is After,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.base == h.base,
        result.0.keeps == h.keeps,
        same_held(result.0.grants@, h.grants@),
        result.0.lost == h.lost,
        forall|i: int| 0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).opens == h.grants@[i].opens,
        forall|i: int| 0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).room == h.grants@[i].room,
{
    let (h, gave) = give_up(h, &names, behind, cause, now);
    if gave {
        return (h, Answer::Wait);
    }
    // The largest position says the server never gets it.
    if h.crossings.len() >= CROSSINGS || log_end(&h).0 == u64::MAX {
        return (h, Answer::Wait);
    }
    let upto = log_end(&h);
    let mut h = wants(h, upto);
    h.crossings.push(Crossing { id, upto, names });
    (h, Answer::After { upto, id })
}

/// Someone waits for `upto`: a reason to sync.
pub(super) fn wants(h: Holder, upto: Position) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result == (Holder { wanted: result.wanted, ..h }),
{
    let mut h = h;
    if h.wanted.0 < upto.0 {
        h.wanted = upto;
    }
    h
}

/// Whether the log has no room for `bytes` more. An empty log takes anything.
fn full(h: &Holder, bytes: u64) -> (result: bool)
    ensures
        !result && h.entries@.len() > 0 ==> h.bytes + bytes <= h.cap_bytes && h.entries@.len()
            < h.cap_entries,
{
    if h.entries.len() == 0 {
        return false;
    }
    h.entries.len() as u64 >= h.cap_entries || h.bytes > h.cap_bytes || bytes > h.cap_bytes
        - h.bytes
}

/// Log one change.
fn append(h: Holder, entry: Entry) -> (result: Holder)
    requires
        inv(h),
        end(h) < u64::MAX,
        h.bytes + entry.bytes <= u64::MAX,
    ensures
        result.carried == h.carried,
        result.losses == h.losses,
        inv(result),
        result.entries@ == h.entries@.push(entry),
        result.base == h.base,
        result.written == h.written,
        result.crossings == h.crossings,
        result.locks == h.locks,
        result.grants == h.grants,
        result.lost == h.lost,
        result.keeps == h.keeps,
{
    let ghost before = h.entries@;
    let mut h = h;
    h.entries.push_back(entry);
    proof {
        log::pushed(before, entry);
    }
    h.bytes += entry.bytes;
    h
}

/// Answer one call.
pub fn call(h: Holder, asked: Call, clock: Clock) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        result.0.carried == h.carried,
        inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.losses == h.losses,
        same_held(result.0.grants@, h.grants@),
        // A lost holder holds nothing: what a program does next is the
        // server's, as for plain NFS.
        h.lost && !(asked.kind is Unlock) && !has_crossing(h.crossings@, asked.id) ==> result.1 is Server
            && result.0 == h,
        // A request asked again gets what it had.
        !(asked.kind is Unlock) && has_crossing(h.crossings@, asked.id) ==> result.0 == h
            && result.1 is After,
        // After a new boot nothing is answered, here or at the server, until
        // the server holds what the disk kept: a file made before the boot
        // would not be there yet.
        !h.lost && !(asked.kind is Unlock) && !has_crossing(h.crossings@, asked.id) && h.base.0
            < h.carried.0 ==> result.1 is Wait,
        // Under a grant that is being taken back, only what the guest kernel
        // still holds of what its programs wrote.
        result.1 is Local && !(asked.kind is Unlock) ==> !h.lost && !h.rejoining && !(
        asked.kind is Outside) && clock.generation == h.generation && clock.now.0 < h.until.0
            && asked.names@.len() >= asked.links && (forall|k: int|
            0 <= k < asked.names@.len() ==> covered(h.grants@, (#[trigger] asked.names@[k])@) || (
            !(asked.write_back is Apart) && (asked.kind is Read || asked.kind is Change) && held_over(
                h.grants@,
                asked.names@[k]@,
            ))) && !crossed_by(h.crossings@, asked.names@, asked.kind is Read),
        // And such a write is not refused for the take back: with room for it
        // in the grant and the log, it is answered here.
        !(asked.write_back is Apart) && (asked.kind matches Kind::Change { bytes, keeps, .. } && !keeps
            && h.bytes + bytes <= u64::MAX) && !h.lost && !h.rejoining && h.carried.0 <= h.base.0
            && clock.generation
            == h.generation && clock.now.0 < h.until.0 && h.crossings@.len() == 0 && h.entries@.len()
            == 0 && end(h) < u64::MAX && asked.names@.len() == 1 && asked.links == 1
            && h.grants@.len() == 1 && covers(h.grants@[0].node@, asked.names@[0]@)
            && h.grants@[0].opens <= h.grants@[0].room.opens && h.grants@[0].room.locks == u64::MAX
            && h.grants@[0].room.blocks == u64::MAX && h.grants@[0].room.inodes == u64::MAX
            ==> result.1 is Local,
        // A place for an open is taken only by one answered here, and only
        // while the grant has one.
        forall|i: int|
            0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).opens == h.grants@[i].opens
                || (asked.kind is Open && result.1 is Local && result.0.grants@[i].opens
                == h.grants@[i].opens + 1 && result.0.grants@[i].opens <= h.grants@[i].room.opens),
        !((asked.kind is Change) && result.1 is Local) ==> result.0.entries == h.entries,
        asked.kind is Change && result.1 is Local ==> result.0.entries@.len() == h.entries@.len() + 1
            && result.0.entries@.subrange(0, h.entries@.len() as int) == h.entries@,
        // What is logged as taken is what its grant's room lost: the room a
        // holder has left and what its log takes are what it was given.
        asked.kind is Change && result.1 is Local ==> exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number
                == result.0.entries@.last().number && result.0.grants@[i].room.blocks
                + result.0.entries@.last().takes.blocks == h.grants@[i].room.blocks
                && result.0.grants@[i].room.inodes + result.0.entries@.last().takes.inodes
                == h.grants@[i].room.inodes,
        !(asked.kind is Lock || asked.kind is Unlock) ==> result.0.locks == h.locks,
        // A deleted file the server has to keep takes one of its places, and
        // none is answered here without one.
        asked.kind matches Kind::Change { keeps, .. } ==> (result.1 is Local ==> {
            &&& keeps ==> h.keeps > 0
            &&& result.0.keeps == h.keeps - if keeps {
                1int
            } else {
                0int
            }
            &&& result.0.entries@.last().keeps == keeps
        }),
        !(asked.kind is Change && result.1 is Local) ==> result.0.keeps == h.keeps,
        // A write that waits or goes to the server takes no room: asked again
        // and again, it leaves the grant as it was.
        asked.kind is Change && !(result.1 is Local) ==> forall|i: int|
            0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).room == h.grants@[i].room,
        // Nothing that changes state goes to the server except held, after
        // the log.
        !h.lost && !(asked.kind is Read || asked.kind is Unlock) ==> !(result.1 is Server),
        result.1 matches Answer::After { upto, id } ==> id == asked.id && (exists|i: int|
            0 <= i < result.0.crossings@.len() && (#[trigger] result.0.crossings@[i]).id == id
                && result.0.crossings@[i].upto == upto && (!has_crossing(h.crossings@, id)
                ==> result.0.crossings@[i].names == asked.names && upto.0 == end(h))),
        result.1 is Server ==> result.0 == h,
{
    // Letting go is never refused.
    if let Kind::Unlock { id, keeps } = asked.kind {
        let back = going_back(&h.grants);
        return unlocked(h, id, keeps, back);
    }
    if let Some(i) = crossing_of(&h.crossings, asked.id) {
        let upto = h.crossings[i].upto;
        return (h, Answer::After { upto, id: asked.id });
    }
    // There is no log to go after. A file that was open at the loss is refused
    // by the shell, which asks [`super::gone`].
    if h.lost {
        return (h, Answer::Server);
    }
    if h.rejoining || clock.generation != h.generation {
        return (h, Answer::Wait);
    }
    // The wait asks for a sync, and is over when the server says durable:
    // what is only applied is lost with a server that crashes.
    if h.base.0 < h.carried.0 {
        let upto = h.carried;
        return (wants(h, upto), Answer::Wait);
    }
    let reads = matches!(asked.kind, Kind::Read);
    if blocked(&h.crossings, &asked.names, reads) {
        return (h, Answer::Wait);
    }
    let outside = matches!(asked.kind, Kind::Outside);
    let fresh = clock.now.0 < h.until.0;
    let claim = claim(&h.grants, &asked.names, asked.links, asked.opened, fresh);
    // A write the program was already told of goes into the log under a grant
    // that is going back, ahead of the RETURN.
    let writes = !matches!(asked.write_back, WriteBack::Apart) && matches!(asked.kind, Kind::Read | Kind::Change { .. });
    let behind = !matches!(asked.write_back, WriteBack::Apart);
    let number = match claim {
        Claim::Alone { number } if !outside => number,
        Claim::Back { number } if writes => number,
        Claim::Back { .. } if !outside => return (h, Answer::Wait),
        Claim::Busy if !outside => return (h, Answer::Wait),
        _ => {
            // A file with one name that is not held has nothing in the log.
            if reads && asked.links <= 1 {
                return (h, Answer::Server);
            }
            let ghost before = h.crossings@;
            let (h, answer) = cross(h, asked.id, asked.names, behind, Cause::OwnCall, clock.now);
            assert(answer is After ==> h.crossings@[before.len() as int] == Crossing {
                id: asked.id,
                upto: answer->upto,
                names: asked.names,
            });
            return (h, answer);
        },
    };
    let linked = asked.links > 1;
    let alone = matches!(claim, Claim::Alone { .. });
    if let Kind::Lock { id } = asked.kind {
        // Listed already: nothing more to list or to take from the grant,
        // but a linked file waits as for its first.
        if lock_at(&h.locks, id).is_some() {
            if linked && going_back(&h.grants) {
                return (h, Answer::Wait);
            }
            return (h, Answer::Local);
        }
    }
    // The server has no room to keep one more deleted file: the change is
    // made there instead, its grants given back first, as with a full grant.
    if matches!(asked.kind, Kind::Change { keeps: true, .. }) && h.keeps == 0 {
        let ghost before = h.crossings@;
        let (h, answer) = cross(h, asked.id, asked.names, behind, Cause::OtherRoom, clock.now);
        assert(answer is After ==> h.crossings@[before.len() as int] == Crossing {
            id: asked.id,
            upto: answer->upto,
            names: asked.names,
        });
        return (h, answer);
    }
    // What waits is asked again, so it must take nothing from the grant: every
    // reason to wait comes before the spend.
    if let Kind::Change { bytes, .. } = asked.kind {
        if h.entries.len() > 0 && (full(&h, bytes) || log_end(&h).0 == u64::MAX) {
            if h.base.0 == u64::MAX {
                return (h, Answer::Wait);
            }
            let upto = Position(h.base.0 + 1);
            return (wants(h, upto), Answer::Wait);
        }
        if log_end(&h).0 == u64::MAX || bytes > u64::MAX - h.bytes {
            return (h, Answer::Wait);
        }
    }
    // What is being adopted takes every lock on a linked file.
    if matches!(asked.kind, Kind::Lock { .. }) && linked && going_back(&h.grants) {
        return (h, Answer::Wait);
    }
    let cost = cost(asked.kind);
    // More than the grant has left: through the server, like the rest.
    let at = held(&h.grants, number);
    let ghost was = h.grants@;
    let ghost slot = at->0 as int;
    let h = match at {
        Some(at) => {
            let grant = &h.grants[at];
            let short = if grant.opens >= grant.room.opens && cost.opens > 0 {
                Cause::OpensRoom
            } else {
                Cause::OtherRoom
            };
            let (h, spent) = spend(h, at, cost);
            if !spent {
                // What the unsent changes took is set aside again when the
                // server has them: wait for that, and keep the folder.
                let end = log_end(&h);
                if matches!(asked.kind, Kind::Change { .. }) && alone && h.base.0 < end.0 {
                    return (wants(h, end), Answer::Wait);
                }
                if reads && asked.links <= 1 {
                    return (h, Answer::Server);
                }
                let ghost before = h.crossings@;
                let (h, answer) = cross(h, asked.id, asked.names, behind, short, clock.now);
                assert(answer is After ==> h.crossings@[before.len() as int] == Crossing {
                id: asked.id,
                upto: answer->upto,
                names: asked.names,
            });
                return (h, answer);
            }
            h
        },
        None => return (h, Answer::Wait),
    };
    match asked.kind {
        Kind::Change { bytes, takes: _, keeps } => {
            let ghost before = h.entries@;
            let taken = Disk { blocks: cost.blocks, inodes: cost.inodes };
            let mut h = append(h, Entry { number, bytes, linked, keeps, takes: taken });
            assert(h.entries@.subrange(0, before.len() as int) =~= before);
            assert(was[slot].number == number && h.grants@[slot].room.blocks + taken.blocks
                == was[slot].room.blocks);
            if keeps {
                h.keeps -= 1;
            }
            (h, Answer::Local)
        },
        Kind::Lock { id } => {
            let mut h = h;
            h.locks.push(Lock { id, number, linked });
            (h, Answer::Local)
        },
        _ => (h, Answer::Local),
    }
}

}
