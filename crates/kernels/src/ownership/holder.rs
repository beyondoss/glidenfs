//! The holder's side: what may be answered without the server, the log of
//! changes the server does not yet hold, and what happens to them.
//!
//! One value per owner, for all its grants: there is one log, so a change
//! made later never arrives first, whichever folder it was made in. It lives
//! in memory that survives the worker and dies with the guest; the owner's
//! identity and the log are also on the guest's disk, unflushed.
//!
//! The caller's contract:
//! * a change is answered only after [`Event::Written`] covers it;
//! * a lock is in that memory before the program is told it holds it;
//! * on [`Due::Establish`] it takes the lock at the server, then says
//!   [`Event::Established`]; on [`Due::Confirm`] it renews the grant and says
//!   [`Event::Confirmed`] when that renewal is accepted;
//! * it names every lock it takes with an `id` it has not used before;
//! * it drops its cache of a node with the grant that covered it;
//! * [`Clock::now`] advances while the holder runs, and
//!   [`Clock::generation`] changes whenever the holder may have been stopped,
//!   restored or copied, before any program runs again. It reads both before
//!   every call and every send, and says [`Event::Woke`] when the platform has
//!   told it which it is, or that it is a copy if nobody will;
//! * on [`Tell::NewOwner`] it takes a new owner id before it sends anything,
//!   and delivers no reply meant for the old one. The log never starts again
//!   under an id the server may still get an old change for;
//! * it says [`Event::Expired`] when the server's lease refuses it;
//! * the names given for a file are distinct names it really has, and `opened`
//!   is the grant the file was opened under;
//! * it sends what [`due`] lists until it is answered.
//!
//! What Verus holds it to, with no bound on the history:
//! * the log is `base` durable changes followed by the entries, with no hole;
//! * `base` moves only on the server's word, so an fsync reported done is
//!   durable;
//! * an entry is sent only after it is written and only past `applied`;
//! * a call is answered alone only within two thirds of the lease, in the
//!   generation the holder was told about, with every name of the file under a
//!   grant that is not being taken back;
//! * lost changes are never reported as saved, and a lost holder stays lost,
//!   holding no grant, until [`Event::Cleared`];
//! * a grant is given back only with none of its changes unsent and none of
//!   its locks still local;
//! * a grant refused while a lock is listed makes the holder lost. A lock is
//!   unlisted only when its grant was still live after the server took it:
//!   a number never comes back, so it was live all along.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Node, is_covered};

mod call;
mod due;
mod grants;
mod life;
mod locks;
mod log;

pub use call::{Answer, Call, Kind, call};
pub use due::{Due, Why, due};

use grants::{give_back, granted, recall, refused, renewed};
use life::{cleared, expired, guest_restarted, rejoined, woke, worker_restarted};
use locks::{confirmed, established};
use log::synced;

verus! {

/// One grant as the holder knows it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Held {
    pub number: u64,
    pub node: Node,
    /// The server is taking it back: nothing more is answered under it.
    pub returning: bool,
}

/// One change not yet durable at the server.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Entry {
    /// The grant it was made under.
    pub number: u64,
    pub bytes: u64,
    /// The file has several names, maybe under several grants.
    pub linked: bool,
}

/// A byte-range or whole-file lock taken without the server. Nobody else can
/// hold one that conflicts while the file is owned.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Lock {
    /// The holder's own name for it.
    pub id: u64,
    /// The grant it was taken under.
    pub number: u64,
    /// The file has several names, maybe under several grants.
    pub linked: bool,
    /// The server has taken it; its grant is not yet known to have been live
    /// then.
    pub taken: bool,
}

/// One owner's holdings and log.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Holder {
    /// The highest grant number ever heard: nothing at or below it is new.
    pub seen: u64,
    /// The guest boot this holder runs in.
    pub boot: u64,
    pub grants: Vec<Held>,
    /// Changes the server holds durably.
    pub base: u64,
    /// Changes the server is believed to have applied.
    pub applied: u64,
    /// Changes whose data is in place: these may be sent and answered.
    pub written: u64,
    /// Changes `base + 1 ..`, in the order they were made.
    pub entries: VecDeque<Entry>,
    /// The entries' bytes.
    pub bytes: u64,
    /// Locks taken here that only the grant still protects.
    pub locks: Vec<Lock>,
    /// Changes or locks were refused: every call fails until cleared.
    pub lost: bool,
    /// The generation the holder was last told about.
    pub generation: u64,
    /// The length of the lease.
    pub lease: u64,
    /// Answer alone only before then.
    pub until: u64,
    /// A grant asked for before then is not taken.
    pub since: u64,
    /// Someone waits for `base` to reach this.
    pub wanted: u64,
    /// When the server last said what is durable.
    pub synced_at: u64,
    /// The guest booted again and the server has not yet said so.
    pub rejoining: bool,
    /// Writers wait at this many entries.
    pub cap_entries: u64,
    /// And at this many bytes.
    pub cap_bytes: u64,
}

/// What the holder reads of time, with every call and event.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Clock {
    pub now: u64,
    /// Changed by the platform at every resume and in every copy.
    pub generation: u64,
}

/// What a message asks of the shell.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Tell {
    Done,
    /// Tell the server the grant is given back.
    Release { number: u64 },
    /// The server has a lock the program let go: unlock it there.
    Unlock { id: u64 },
    /// What the owner's id named is left to the original: take a new one.
    NewOwner,
}

/// What happened.
#[derive(Debug)]
pub enum Event {
    /// The server's grant, answering a request sent at `sent` in
    /// `generation`.
    Granted { number: u64, node: Node, upto: u64, sent: u64, generation: u64 },
    /// The lease was renewed by a request sent at `sent` in `generation`.
    Renewed { sent: u64, generation: u64 },
    /// The lease refuses this holder: it ran out.
    Expired { at: u64 },
    Recall { number: u64 },
    /// Give back a recalled grant that has nothing left to send.
    GiveBack { number: u64 },
    /// The server has applied this many changes.
    Position { upto: u64 },
    /// The server holds this many durably.
    Synced { upto: u64 },
    Stale { number: u64 },
    /// A change could not run at the server, and none after it will.
    Failed,
    /// The server takes this boot's changes, and holds `upto` durably.
    Rejoined { boot: u64, upto: u64 },
    /// The server holds nothing for this owner.
    Unknown,
    /// The server now holds this lock.
    Established { id: u64 },
    /// A renewal asked for after [`Event::Established`] was accepted.
    Confirmed { id: u64 },
    /// The data of the changes up to this position is in place.
    Written { upto: u64 },
    /// The worker crashed and another took over the same memory.
    WorkerRestarted,
    /// The guest booted again with what its disk kept of the log.
    GuestRestarted { kept: u64, boot: u64 },
    /// The platform: this is the one that slept, or a copy of it.
    Woke { copy: bool },
    /// The last file that was open when the holder was lost has been closed,
    /// or the file system was detached.
    Cleared,
}

/// Whether an fsync of everything up to a position may return.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Saved {
    Yes,
    NotYet,
    Lost,
}

/// The log's end.
pub open spec fn end(h: Holder) -> int {
    h.base + h.entries@.len()
}

pub open spec fn inv(h: Holder) -> bool {
    &&& h.bytes == log::total(h.entries@)
    &&& h.base <= h.applied <= h.written <= end(h)
    &&& end(h) <= u64::MAX
    &&& h.lost ==> h.grants@.len() == 0
}

/// A grant under which `node` may be answered alone.
pub open spec fn covered(grants: Seq<Held>, node: Seq<u64>) -> bool {
    exists|i: int|
        0 <= i < grants.len() && super::covers((#[trigger] grants[i]).node@, node) && !grants[i].returning
}

impl Holder {
    /// An owner that holds nothing, with its lease and cap.
    pub fn new(lease: u64, cap_entries: u64, cap_bytes: u64, boot: u64) -> (result: Holder)
        ensures
            inv(result),
            !result.lost,
            result.lease == lease,
    {
        Holder {
            seen: 0,
            boot,
            grants: Vec::new(),
            base: 0,
            applied: 0,
            written: 0,
            entries: VecDeque::new(),
            bytes: 0,
            locks: Vec::new(),
            lost: false,
            generation: 0,
            lease,
            until: 0,
            since: 0,
            wanted: 0,
            synced_at: 0,
            rejoining: false,
            cap_entries,
            cap_bytes,
        }
    }
}

/// The log's end, which [`inv`] keeps in range.
pub fn log_end(h: &Holder) -> (result: u64)
    requires
        inv(*h),
    ensures
        result == end(*h),
{
    h.base + h.entries.len() as u64
}

/// Whether an fsync that saw the log end at `upto` may return.
pub fn saved(h: &Holder, upto: u64) -> (result: Saved)
    ensures
        result is Yes <==> upto <= h.base,
        result is Lost <==> upto > h.base && h.lost,
{
    if upto <= h.base {
        Saved::Yes
    } else if h.lost {
        Saved::Lost
    } else {
        Saved::NotYet
    }
}

/// Decide one event.
pub fn step(h: Holder, event: Event, clock: Clock) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        inv(result.0),
        // Only the server's word, or a new log, moves the durable position.
        result.0.base != h.base ==> match event {
            Event::Synced { upto } => result.0.base == upto && upto > h.base,
            Event::Granted { upto, .. } => result.0.base == upto && upto > h.base
                && h.entries@.len() == 0 && !h.rejoining,
            Event::Rejoined { upto, .. } => result.0.base == upto && upto > h.base,
            Event::Unknown | Event::Woke { .. } => h.entries@.len() == 0 && result.0.base == 0,
            Event::Cleared => result.0.base == 0,
            _ => false,
        },
        h.lost && !(event is Cleared || event is GuestRestarted) ==> result.0.lost,
        // A copy never keeps the original's id.
        event matches Event::Woke { copy } ==> (copy ==> result.1 is NewOwner),
        // A lock leaves the list only when its program or the server says so,
        // or everything goes.
        !(event is Confirmed || event is GuestRestarted || event is Woke || event is Cleared)
            ==> result.0.locks@.len() >= h.locks@.len(),
{
    // Unannounced: nothing is heard until the platform says which this is.
    let heard = clock.generation == h.generation || matches!(
        event,
        Event::Woke { .. } | Event::Written { .. } | Event::WorkerRestarted
            | Event::GuestRestarted { .. } | Event::Cleared
    );
    if !heard {
        return (h, Tell::Done);
    }
    match event {
        Event::Granted { number, node, upto, sent, generation } => {
            if generation != h.generation || sent < h.since {
                (h, Tell::Done)
            } else {
                (granted(h, number, node, upto, sent), Tell::Done)
            }
        },
        Event::Renewed { sent, generation } => if generation == h.generation {
            (renewed(h, sent), Tell::Done)
        } else {
            (h, Tell::Done)
        },
        Event::Expired { at } => (expired(h, at), Tell::Done),
        Event::Recall { number } => recall(h, number),
        Event::GiveBack { number } => give_back(h, number),
        Event::Position { upto } => {
            let mut h = h;
            if !h.lost && h.base <= upto && upto <= h.written {
                h.applied = upto;
            }
            (h, Tell::Done)
        },
        Event::Synced { upto } => if h.lost {
            (h, Tell::Done)
        } else {
            (synced(h, upto, clock.now), Tell::Done)
        },
        Event::Stale { number } => if grants::knows(&h, number) {
            (refused(h), Tell::Done)
        } else {
            (h, Tell::Done)
        },
        Event::Failed => {
            let mut h = refused(h);
            h.lost = true;
            (h, Tell::Done)
        },
        Event::Rejoined { boot, upto } => (rejoined(h, boot, upto, clock.now), Tell::Done),
        Event::Unknown => life::unknown(h),
        Event::Established { id } => established(h, id),
        Event::Confirmed { id } => (confirmed(h, id), Tell::Done),
        Event::Written { upto } => {
            let end = log_end(&h);
            let mut h = h;
            if h.written < upto && upto <= end {
                h.written = upto;
            }
            (h, Tell::Done)
        },
        Event::WorkerRestarted => (worker_restarted(h), Tell::Done),
        Event::GuestRestarted { kept, boot } => (
            guest_restarted(h, kept, boot, clock.generation),
            Tell::Done,
        ),
        Event::Woke { copy } => woke(h, copy, clock.generation),
        Event::Cleared => cleared(h),
    }
}

}
