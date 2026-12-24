//! A program's call: answered here, or not yet, or at the server.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::locks::unlocked;
#[cfg(verus_keep_ghost)]
use super::log;
use super::{Clock, Crossing, Entry, Held, Holder, Lock, Node, is_covered, log_end};
use crate::ownership::{CrossId, GrantId, LockId, Position};
#[cfg(verus_keep_ghost)]
use super::{covered, crossed_by, end, holds_back, inv};

verus! {

/// The most requests a holder has at the server beside its log.
pub const CROSSINGS: usize = 64;

/// What a program asks for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Kind {
    Read,
    /// A change inside the holder's grants, this large.
    Change { bytes: u64 },
    /// A byte-range or whole-file lock, named by the holder.
    Lock { id: LockId },
    /// Let such a lock go.
    Unlock { id: LockId },
    /// A change that is not an entry: it reaches outside the grants, or the
    /// log has no word for it.
    Outside,
}

/// One call.
#[derive(Debug)]
pub struct Call {
    /// Every name of the object, after the change for a change. A folder has
    /// one. A rename or link also gives the names it makes.
    pub names: Vec<Node>,
    /// How many names the file system says it has.
    pub links: u64,
    /// The grant it was opened under, for a file left with no name.
    pub opened: Option<GrantId>,
    pub kind: Kind,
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
    /// An error to the program.
    Error,
}

/// What the grants say about one object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Claim {
    /// Every name is under a fresh grant; the change is logged under this one.
    Alone { number: GrantId },
    /// Every name is under a grant, but one is being taken back or the lease
    /// is not fresh.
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
{
    let mut i: usize = 0;
    while i < grants.len()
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
        found matches Some(i) ==> i < grants@.len() && grants@[i as int].number == number,
{
    let mut i: usize = 0;
    while i < grants.len()
        decreases grants.len() - i,
    {
        if grants[i].number.0 == number.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn claim(grants: &Vec<Held>, names: &Vec<Node>, links: u64, opened: Option<GrantId>, fresh: bool) -> (result:
    Claim)
    ensures
        result is Alone ==> fresh && names@.len() >= links && forall|k: int|
            0 <= k < names@.len() ==> covered(grants@, (#[trigger] names@[k])@),
{
    // No name left: what it was opened under still covers it.
    if links == 0 && names.len() == 0 {
        let Some(number) = opened else {
            return Claim::Elsewhere;
        };
        let Some(i) = held(grants, number) else {
            return Claim::Elsewhere;
        };
        return if grants[i].recalled.is_some() || !fresh {
            Claim::Busy
        } else {
            Claim::Alone { number }
        };
    }
    if names.len() == 0 || (names.len() as u64) < links {
        return Claim::Elsewhere;
    }
    let mut number = GrantId(0);
    let mut busy = !fresh;
    let mut k: usize = 0;
    while k < names.len()
        invariant
            k <= names.len(),
            !busy ==> fresh,
            !busy ==> forall|j: int| 0 <= j < k ==> covered(grants@, (#[trigger] names@[j])@),
        decreases names.len() - k,
    {
        let Some(i) = covering(grants, &names[k]) else {
            return Claim::Elsewhere;
        };
        if grants[i].recalled.is_some() {
            busy = true;
        } else {
            assert(covered(grants@, names@[k as int]@));
        }
        number = grants[i].number;
        k += 1;
    }
    if busy {
        Claim::Busy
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

/// To the server, after the log as it stands, holding what it names until it
/// is done.
fn cross(h: Holder, names: Vec<Node>) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.1 is Wait ==> result.0 == h,
        result.1 matches Answer::After { upto, id } ==> upto.0 == end(h) && result.0.crossings@
            == h.crossings@.push(Crossing { id, upto, names }),
        result.1 is Wait || result.1 is After,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.base == h.base,
        result.0.grants == h.grants,
        result.0.lost == h.lost,
{
    if h.crossings.len() >= CROSSINGS || h.next.0 == u64::MAX {
        return (h, Answer::Wait);
    }
    let upto = log_end(&h);
    let mut h = wants(h, upto);
    let id = h.next;
    h.next = CrossId(id.0 + 1);
    h.crossings.push(Crossing { id, upto, names });
    (h, Answer::After { upto, id })
}

/// Someone waits for `upto`: a reason to sync.
fn wants(h: Holder, upto: Position) -> (result: Holder)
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
        inv(result),
        result.entries@ == h.entries@.push(entry),
        result.base == h.base,
        result.written == h.written,
        result.crossings == h.crossings,
        result.locks == h.locks,
        result.grants == h.grants,
        result.lost == h.lost,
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
        inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        h.lost ==> result.1 is Error,
        result.1 is Local && !(asked.kind is Unlock) ==> !h.lost && !h.rejoining && !(
        asked.kind is Outside) && clock.generation == h.generation && clock.now.0 < h.until.0
            && asked.names@.len() >= asked.links && (forall|k: int|
            0 <= k < asked.names@.len() ==> covered(h.grants@, (#[trigger] asked.names@[k])@))
            && !crossed_by(h.crossings@, asked.names@, asked.kind is Read),
        !((asked.kind is Change) && result.1 is Local) ==> result.0.entries == h.entries,
        asked.kind is Change && result.1 is Local ==> result.0.entries@.len() == h.entries@.len() + 1
            && result.0.entries@.subrange(0, h.entries@.len() as int) == h.entries@,
        !(asked.kind is Lock || asked.kind is Unlock) ==> result.0.locks == h.locks,
        // Nothing that changes state goes to the server except held, after
        // the log.
        !(asked.kind is Read || asked.kind is Unlock) ==> !(result.1 is Server),
        result.1 matches Answer::After { upto, id } ==> upto.0 == end(h) && exists|i: int|
            0 <= i < result.0.crossings@.len() && (#[trigger] result.0.crossings@[i]).id == id
                && result.0.crossings@[i].names == asked.names,
        result.1 is Server ==> result.0 == h,
{
    if h.lost {
        return (h, Answer::Error);
    }
    if let Kind::Unlock { id } = asked.kind {
        let back = going_back(&h.grants);
        return unlocked(h, id, back);
    }
    if h.rejoining || clock.generation != h.generation {
        return (h, Answer::Wait);
    }
    let reads = matches!(asked.kind, Kind::Read);
    if blocked(&h.crossings, &asked.names, reads) {
        return (h, Answer::Wait);
    }
    let outside = matches!(asked.kind, Kind::Outside);
    let fresh = clock.now.0 < h.until.0;
    let claim = claim(&h.grants, &asked.names, asked.links, asked.opened, fresh);
    let number = match claim {
        Claim::Alone { number } if !outside => number,
        Claim::Busy if !outside => return (h, Answer::Wait),
        _ => {
            // A file with one name that is not held has nothing in the log.
            if reads && asked.links <= 1 {
                return (h, Answer::Server);
            }
            let ghost before = h.crossings@;
            let (h, answer) = cross(h, asked.names);
            assert(answer is After ==> h.crossings@[before.len() as int].names == asked.names);
            return (h, answer);
        },
    };
    let linked = asked.links > 1;
    match asked.kind {
        Kind::Change { bytes } => {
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
            let ghost before = h.entries@;
            let h = append(h, Entry { number, bytes, linked });
            assert(h.entries@.subrange(0, before.len() as int) =~= before);
            (h, Answer::Local)
        },
        Kind::Lock { id } => {
            // What is being adopted takes every lock on a linked file.
            if linked && going_back(&h.grants) {
                return (h, Answer::Wait);
            }
            let mut h = h;
            h.locks.push(Lock { id, number, linked });
            (h, Answer::Local)
        },
        _ => (h, Answer::Local),
    }
}

}
