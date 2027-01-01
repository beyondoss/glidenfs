//! Who owns a file or folder, and what its holder may answer without asking.
//!
//! [`server::step`] is the server's side; [`holder::call`] answers a program
//! and [`holder::step`] takes a message. None does I/O or reads a clock. A
//! holder may run on the host or inside the sandbox; nothing here knows which.
//! The model in `tests/ownership_model` runs these functions.
//!
//! A node is named by its chain from the export root. A grant on a node
//! covers every node whose chain starts with it. An empty chain is a node whose
//! folder is not known: it may be in any folder, so every grant but the
//! caller's own is in its way and no folder is lent while it is in use.
//!
//! Beside them, pure rules the shells share: [`server::lend`] (which folder is
//! lent), [`redo`] (batches, and replay after a server crash), [`window`] (how
//! long a create is named by id) and [`valid`] (where a read of a changed file comes from).
//!
//! # Left out
//!
//! The one list of what neither the proofs nor the model cover:
//! * file contents, offsets, partial writes and attributes ([`valid`] decides
//!   only where a byte is read from);
//! * the wire format and authentication: an owner id is taken as proven, and as
//!   one a copy does not get;
//! * the memory and the disk a holder's state is kept in: a worker crash is
//!   between steps, and a guest's disk keeps all of the log or none of it;
//! * replies of the old boot reaching the new one (its connection is gone);
//! * the shell's rule that a HELLO closes its owner's older connections: the
//!   model takes it as given;
//! * what an owner does between a change or flush of its failing and hearing
//!   of it: the model counts that as lost;
//! * two crossings' order at the server, which runs one at a time under its
//!   lock;
//! * whether applying a change and recording its position are atomic (see
//!   [`redo`]; its batches are tested, not modelled);
//! * how long the server takes over its own part of a take back (a flush),
//!   which counts against the owner's time;
//! * the server's lease itself (State's), and clocks running at different rates
//!   by more than the third of a lease the holder keeps back;
//! * the handles a create makes and when the server forgets an id;
//! * performance, other tenants, and more than two holders, one plain client and
//!   the model's few files. Its locks are one lock on one file; only revoking a
//!   lapsed one is the real courtesy kernel.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

pub mod asks;
pub mod expiry;
pub mod holder;
pub mod index;
pub mod parents;
pub mod redo;
pub mod room;
pub mod server;
pub mod valid;
pub mod window;

verus! {

/// Whose grants and log: the 128 random bits made with its ring.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OwnerId(pub u128);

/// Who the server attests a connection to be: a sandbox. A copy of one is
/// another.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Principal(pub u64);

/// A grant's number; never given twice.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GrantId(pub u64);

/// An entry's number in one owner's log. Never reused: it runs on across
/// boots.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Position(pub u64);

/// One boot of a holder's guest; only rises.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Boot(pub u64);

/// A holder's name for a lock it took alone.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LockId(pub u64);

/// A holder's name for a request that goes to the server beside its log.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CrossId(pub u64);

/// One file or folder.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeId(pub u64);

/// A time, or a length of it, in milliseconds.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Millis(pub u64);

/// The chain of a file or folder from the export root, itself last.
pub type Node = Vec<NodeId>;

/// The NFS lease (RFC 8881 8.3). Both sides take the lease as an input.
pub const LEASE: Millis = Millis(90_000);
/// How long a node stays ungranted after someone else had to wait for it.
pub const COOL_MS: u64 = 30_000;
/// The same where its own holder's request had to wait for it: as long as that
/// holder asks for nothing after it gave a grant back for a call of its own
/// ([`asks`]), so that waiting costs it no lending.
pub const OWN_COOL_MS: u64 = 5_000;
/// How long after the last name lent a grant may go: twice the longest a name
/// is lent, since the guest kernel starts the time when the program's task
/// takes the reply.
pub const LEND: Millis = Millis(500);
/// Unsent changes a holder may keep before writers wait (measured: 50,000
/// take over 2 s to give back).
pub const CAP_ENTRIES: u64 = 20_000;

/// The most files deleted while open the server keeps for one owner. A GRANT
/// says how many of these are free, and a holder sends the server a change
/// that would keep one more than that.
pub const KEPT_MOST: u64 = 2 * CAP_ENTRIES;
/// How many more files deleted while open may be kept for an owner that has
/// `kept` of `most`: what a GRANT says.
pub fn keeps_left(most: u64, kept: u64) -> (result: u64)
    ensures
        result == if kept < most {
            most - kept
        } else {
            0int
        },
{
    most.saturating_sub(kept)
}

/// Whether the server keeps one more for an owner that has `kept` of `most`.
/// `again`: this one is kept already, and a repeat keeps it again.
pub fn may_keep(most: u64, kept: u64, again: bool) -> (result: bool)
    ensures
        result == (again || kept < most),
{
    again || keeps_left(most, kept) > 0
}

/// Whether the server removes the hidden name of a file deleted while open:
/// nobody will ask for it once its owner holds no grant, so has nothing left
/// to hand over, and no client has it open. Never during grace, while opens
/// are still being reclaimed. The caller asks `holds` and `open` while nothing
/// of the owner's can be handed over, and `open` after `holds`.
pub fn forgets(grace: bool, holds: bool, open: bool) -> (result: bool)
    ensures
        result == (!grace && !holds && !open),
{
    !grace && !holds && !open
}

/// What becomes of an open in a page a holder gives back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Adopts {
    /// The grant answers for the file.
    Granted,
    /// It lies elsewhere: another's to give.
    Elsewhere,
    /// Where it lies is not known: opened only as the user could without a
    /// grant, once nobody else is lent anything it might lie under.
    Ask,
    /// Where it lies is not known, and the server waits for reclaims: opened
    /// only as the user could without a grant, and at once, as a reclaim is.
    /// The holder had it open before the restart, and waiting for another's
    /// folder could wait for a reclaim that waits for this one.
    Held,
}

/// An open in a page: of a file `kept` for this owner, `covered` by the grant,
/// or `placed` somewhere the server knows, while it `reclaims` or not.
pub fn adopts(kept: bool, covered: bool, placed: bool, reclaims: bool) -> (result: Adopts)
    ensures
        result is Granted <==> kept || covered,
        result is Elsewhere <==> !kept && !covered && placed,
        result is Held <==> !kept && !covered && !placed && reclaims,
{
    if kept || covered {
        Adopts::Granted
    } else if placed {
        Adopts::Elsewhere
    } else if reclaims {
        Adopts::Held
    } else {
        Adopts::Ask
    }
}

/// Where a lock call is answered, made through an open the server has, of a
/// file that is lent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Through {
    /// By the holder, as through an open the server does not have: a lock
    /// taken is listed, and goes to the server with its grant.
    Here,
    /// By the server, with the grant kept: the program lets go of what the
    /// server holds for it.
    AtServer,
    /// By the server, which is given the grant first: it must have every lock
    /// listed before it takes another.
    GiveBack,
}

/// A lock call through an open the server has: `usable`, that the server still
/// has it and it is of the file the holder names; `locked_there`, that the
/// server holds a lock of the file for this mount; `lets_go`, that the call
/// only lets go.
///
/// Never here while the server holds a lock of this mount's: what one owner
/// holds of a file is let go of at one place.
pub fn lock_through(usable: bool, locked_there: bool, lets_go: bool) -> (result: Through)
    ensures
        result is Here <==> usable && !locked_there,
        result is AtServer <==> usable && locked_there && lets_go,
{
    if !usable {
        Through::GiveBack
    } else if !locked_there {
        Through::Here
    } else if lets_go {
        Through::AtServer
    } else {
        Through::GiveBack
    }
}

/// Whether a restarted server, whose table `waits`, is done waiting: the lease
/// has passed or every owner with a log has said HELLO. State must be done
/// waiting for reclaims too.
pub fn grace_over(waits: bool, passed: bool, all_heard: bool) -> (result: bool)
    ensures
        result == (waits && (passed || all_heard)),
{
    waits && (passed || all_heard)
}

/// The same limit in bytes.
pub const CAP_BYTES: u64 = 200 * 1024 * 1024;

/// `a`'s chain starts `b`'s: a grant on `a` covers `b`.
pub open spec fn covers(a: Seq<NodeId>, b: Seq<NodeId>) -> bool {
    a.len() <= b.len() && forall|i: int| 0 <= i < a.len() ==> #[trigger] a[i] == b[i]
}

/// One is at or below the other.
pub open spec fn overlapping(a: Seq<NodeId>, b: Seq<NodeId>) -> bool {
    covers(a, b) || covers(b, a)
}

/// Whether a grant on `a` covers `b`.
pub fn is_covered(a: &Node, b: &Node) -> (result: bool)
    ensures
        result == covers(a@, b@),
{
    if a.len() > b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len() <= b.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] a@[k] == b@[k],
        decreases a.len() - i,
    {
        if a[i].0 != b[i].0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether two grants could not both be held.
pub fn overlaps(a: &Node, b: &Node) -> (result: bool)
    ensures
        result == overlapping(a@, b@),
{
    is_covered(a, b) || is_covered(b, a)
}

}
