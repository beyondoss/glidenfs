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
use super::{Clock, Entry, Held, Holder, Lock, Node, is_covered, log_end};
#[cfg(verus_keep_ghost)]
use super::{covered, end, inv};

verus! {

/// What a program asks for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Kind {
    Read,
    /// A change inside the holder's grants, this large.
    Change { bytes: u64 },
    /// A byte-range or whole-file lock, named by the holder.
    Lock { id: u64 },
    /// Let such a lock go.
    Unlock { id: u64 },
    /// A change that reaches outside the grants: a rename or link across
    /// their edge.
    Outside,
}

/// One call.
#[derive(Debug)]
pub struct Call {
    /// Every name of the object, after the change for a change. A folder has
    /// one.
    pub names: Vec<Node>,
    /// How many names the file system says it has.
    pub links: u64,
    /// The grant it was opened under, for a file left with no name.
    pub opened: Option<u64>,
    pub kind: Kind,
}

/// What to do with it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Answer {
    /// Answered here.
    Local,
    /// Ask again once the server holds `upto` changes durably.
    After { upto: u64 },
    /// Ask again once a grant has been given back, the holder has rejoined or
    /// the platform has said what it woke as.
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
    Alone { number: u64 },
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

pub(super) fn held(grants: &Vec<Held>, number: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len() && grants@[i as int].number == number,
{
    let mut i: usize = 0;
    while i < grants.len()
        decreases grants.len() - i,
    {
        if grants[i].number == number {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn claim(grants: &Vec<Held>, names: &Vec<Node>, links: u64, opened: Option<u64>, fresh: bool) -> (result:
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
        return if grants[i].returning || !fresh {
            Claim::Busy
        } else {
            Claim::Alone { number }
        };
    }
    if names.len() == 0 || (names.len() as u64) < links {
        return Claim::Elsewhere;
    }
    let mut number: u64 = 0;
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
        if grants[i].returning {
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

/// Through the server, but never ahead of the log as it stands now.
fn after_log(h: Holder) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.1 is Server <==> h.entries@.len() == 0,
        result.1 matches Answer::After { upto } ==> upto == end(h),
        result.1 is Server || result.1 is After,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.base == h.base,
        result.0.grants == h.grants,
        result.0.lost == h.lost,
{
    if h.entries.len() == 0 {
        return (h, Answer::Server);
    }
    let upto = log_end(&h);
    (wants(h, upto), Answer::After { upto })
}

/// Someone waits for `upto`: a reason to sync.
fn wants(h: Holder, upto: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.entries == h.entries,
        result.locks == h.locks,
        result.base == h.base,
        result.grants == h.grants,
        result.lost == h.lost,
{
    let mut h = h;
    if h.wanted < upto {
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
        asked.kind is Outside) && clock.generation == h.generation && clock.now < h.until
            && asked.names@.len() >= asked.links && forall|k: int|
            0 <= k < asked.names@.len() ==> covered(h.grants@, (#[trigger] asked.names@[k])@),
        !((asked.kind is Change) && result.1 is Local) ==> result.0.entries == h.entries,
        asked.kind is Change && result.1 is Local ==> result.0.entries@.len() == h.entries@.len() + 1
            && result.0.entries@.subrange(0, h.entries@.len() as int) == h.entries@,
        !(asked.kind is Lock || asked.kind is Unlock) ==> result.0.locks == h.locks,
        // Nothing that changes state overtakes the log.
        !(asked.kind is Read || asked.kind is Unlock) && result.1 is Server ==> h.entries@.len() == 0,
{
    if h.lost {
        return (h, Answer::Error);
    }
    if let Kind::Unlock { id } = asked.kind {
        return unlocked(h, id);
    }
    if h.rejoining || clock.generation != h.generation {
        return (h, Answer::Wait);
    }
    if matches!(asked.kind, Kind::Outside) {
        return after_log(h);
    }
    let fresh = clock.now < h.until;
    let number = match claim(&h.grants, &asked.names, asked.links, asked.opened, fresh) {
        Claim::Alone { number } => number,
        Claim::Busy => return (h, Answer::Wait),
        Claim::Elsewhere => {
            // A file with one name that is not held has nothing in the log.
            if matches!(asked.kind, Kind::Read) && asked.links <= 1 {
                return (h, Answer::Server);
            }
            return after_log(h);
        },
    };
    match asked.kind {
        Kind::Change { bytes } => {
            if h.entries.len() > 0 && (full(&h, bytes) || log_end(&h) == u64::MAX) {
                if h.base == u64::MAX {
                    return (h, Answer::Wait);
                }
                let upto = h.base + 1;
                return (wants(h, upto), Answer::After { upto });
            }
            if log_end(&h) == u64::MAX || bytes > u64::MAX - h.bytes {
                return (h, Answer::Wait);
            }
            let ghost before = h.entries@;
            let h = append(h, Entry { number, bytes, linked: asked.links > 1 });
            assert(h.entries@.subrange(0, before.len() as int) =~= before);
            (h, Answer::Local)
        },
        Kind::Lock { id } => {
            let mut h = h;
            h.locks.push(Lock { id, number, linked: asked.links > 1, taken: false });
            (h, Answer::Local)
        },
        _ => (h, Answer::Local),
    }
}

}
