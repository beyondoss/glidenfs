//! The server's side: grants, take back, the end of an owner and where each
//! holder's log stands.
//!
//! The server has no clock for leases: the one lease is State's, which says
//! [`Event::LeaseEnded`].
//!
//! The caller's contract:
//! * `grants`, `last`, `floor` and each log's `boot`, `durable` and `failed`
//!   are on disk before the reply of the step that changed them is sent;
//! * [`Reply::Apply`] names one change to run. It runs them one at a time, in
//!   position order, and says [`Event::Finished`] for each. After one fails it
//!   runs none of the rest;
//! * running a change and recording that it finished are one atomic step, or
//!   the change is idempotent (`redo`);
//! * on [`Reply::Flush`] it makes the volume durable, outside the table's
//!   lock, then says [`Event::SyncDone`] with the same position;
//! * it keeps sending a recall for every number in [`Server::recalled`];
//! * it says [`Event::Gone`] for a client that disconnects;
//! * the platform says [`Event::Woke`] for every sleep it announced, whether or
//!   not that holder ran again.
//!
//! What Verus holds it to, with no bound on the history:
//! * no two grants overlap, so no node ever has two owners;
//! * an owner with a change running keeps its grants, whatever happens;
//! * nothing is kept about an owner that holds nothing: a recalled number is a
//!   live grant's and a log is a grant holder's (a waiter goes when it is
//!   served, gone or has stopped asking), and there are at most
//!   [`MAX_GRANTS`] grants and [`MAX_WAITERS`] waiters;
//! * `durable <= applied <= started`: a change counts as applied only once it
//!   has run, and as saved only once the volume says so;
//! * every number is given once, restarts included;
//! * a change, sync or renewal under a number that is not live for its sender
//!   does nothing and is answered [`Reply::Stale`];
//! * a holder's changes are told to run one position at a time, never past a
//!   gap, and never one from another boot of its guest.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{GrantId, Node, OwnerId};

mod access;
mod grant;
mod list;
mod log;
mod tidy;

pub use grant::promised;

use access::{access, platform};
use grant::{Ask, grant};
use log::{change, finished, lease_ended, rejoin, release, renew, restart, sync, sync_done};

verus! {

/// The most grants one export has. Every access walks them all
/// (`tests/ownership_rows.rs` asserts what that costs at this many).
pub const MAX_GRANTS: usize = 1024;

/// The most requests remembered as waiting. Past it they wait all the same.
pub const MAX_WAITERS: usize = 4096;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Grant {
    pub number: u64,
    pub owner: u64,
    pub node: Node,
}

/// Why nothing more of a log is applied.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Failure {
    /// The change that did not run.
    pub position: u64,
    pub errno: u32,
}

/// Where one owner's log stands here.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Log {
    pub owner: u64,
    /// The boot of the guest whose changes are taken.
    pub boot: u64,
    /// Told to run.
    pub started: u64,
    /// Ran.
    pub applied: u64,
    /// Ran, and on the volume for good.
    pub durable: u64,
    pub failed: Option<Failure>,
    /// The lease ended with something still to finish.
    pub ending: bool,
}

/// Someone told to wait. No grant is made over it until it is served.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Waiter {
    pub who: u64,
    pub node: Node,
    /// It has stopped asking if it has not asked again by then.
    pub until: u64,
}

/// A node that was contended and is left to plain NFS until `until`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Cooled {
    pub node: Node,
    pub until: u64,
}

/// One export's ownership table.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct Server {
    /// The last number given. Durable.
    pub last: u64,
    /// Durable.
    pub grants: Vec<Grant>,
    /// `boot`, `durable` and `failed` are durable; the rest is lost at a
    /// restart.
    pub logs: Vec<Log>,
    /// Where a new log starts: no dropped one had got further. Durable.
    pub floor: u64,
    /// Numbers being taken back.
    pub recalled: Vec<u64>,
    pub waiters: Vec<Waiter>,
    pub cooled: Vec<Cooled>,
    /// Owners that announced a sleep.
    pub sleeping: Vec<u64>,
    /// After a restart, until clients have reclaimed their state.
    pub grace: bool,
}

/// What happened.
#[derive(Debug)]
pub enum Event {
    /// A holder asks to own `node`.
    Grant {
        owner: OwnerId,
        boot: u64,
        node: Node,
        /// Every node below or at `node` that another client has open,
        /// locked, delegated or has a request running on. The caller may
        /// list more.
        busy: Vec<Node>,
        /// The owner has locks or other state that was revoked and that it
        /// has not freed yet: it must hear of that before it answers alone.
        revoked: bool,
        /// How many holders' worth of unsent changes the volume can still
        /// promise, counting those already promised.
        room: u64,
    },
    /// A client that answers nothing itself, or a holder outside its grants,
    /// is about to read or change these nodes.
    Access {
        who: OwnerId,
        touched: Vec<Node>,
        /// The request moves or removes what it touches.
        moves: bool,
    },
    /// Change number `seq` of `owner`'s log, made under grant `number`.
    Change { owner: OwnerId, boot: u64, number: GrantId, seq: u64 },
    /// Change `seq` ran, or could not.
    Finished { owner: OwnerId, seq: u64, errno: Option<u32> },
    /// The holder wants what was applied to be durable.
    Sync { owner: OwnerId, number: GrantId },
    /// The volume holds everything up to `upto` for good.
    SyncDone { owner: OwnerId, upto: u64 },
    /// The holder gives a grant back; all its changes are durable.
    Release { owner: OwnerId, number: GrantId },
    /// Whether the grant is live.
    Renew { owner: OwnerId, number: GrantId },
    /// The guest of `owner` booted again and kept part of its log.
    Rejoin { owner: OwnerId, boot: u64 },
    /// The platform: the holder is about to sleep, be copied or snapshotted.
    WillSleep { owner: OwnerId },
    Woke { owner: OwnerId },
    /// The owner's lease ran out, or the holder is stopped and will not run
    /// again.
    LeaseEnded { owner: OwnerId },
    /// A client that was waiting has gone.
    Gone { who: OwnerId },
    Restarted,
    GraceOver,
    /// Time passed.
    Tick,
}

/// What to answer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Reply {
    /// `upto` is where the holder's log stands here.
    Granted { number: u64, upto: u64 },
    /// No grant: carry on with plain NFS.
    Refused,
    /// The access may run.
    Admit,
    /// NFS4ERR_DELAY.
    Wait,
    /// Run change `seq`.
    Apply { seq: u64 },
    /// The change is not told to run now; this many have run.
    Position { upto: u64 },
    /// Make the volume durable and say so with [`Event::SyncDone`].
    Flush { upto: u64 },
    Synced { upto: u64 },
    /// The new boot's log starts after `upto`, all of it durable.
    Rejoined { boot: u64, upto: u64 },
    Released { number: u64 },
    Renewed { number: u64 },
    /// This change could not run, and none after it will.
    Failed { position: u64, errno: u32 },
    Stale { number: u64 },
    Done,
}

pub open spec fn disjoint(grants: Seq<Grant>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < grants.len() ==> !super::overlapping(
            (#[trigger] grants[i]).node@,
            (#[trigger] grants[j]).node@,
        ) && grants[i].number != grants[j].number
}

pub open spec fn numbered(grants: Seq<Grant>, last: u64) -> bool {
    forall|i: int| 0 <= i < grants.len() ==> (#[trigger] grants[i]).number <= last
}

/// Every grant of `new` was already in `old`.
pub open spec fn kept(new: Seq<Grant>, old: Seq<Grant>) -> bool {
    forall|i: int| 0 <= i < new.len() ==> old.contains(#[trigger] new[i])
}

pub open spec fn has_owner(grants: Seq<Grant>, owner: u64) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).owner == owner
}

pub open spec fn numbers(grants: Seq<Grant>, number: u64) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == number
}

/// Every row about an owner belongs to a live grant.
pub open spec fn tidy(s: Server) -> bool {
    &&& forall|i: int| 0 <= i < s.recalled@.len() ==> numbers(s.grants@, #[trigger] s.recalled@[i])
    &&& forall|i: int| 0 <= i < s.logs@.len() ==> has_owner(s.grants@, (#[trigger] s.logs@[i]).owner)
}

/// What every log row keeps.
pub open spec fn sound(log: Log) -> bool {
    &&& log.durable <= log.applied <= log.started
    &&& log.failed is Some ==> log.started == log.applied
}

pub open spec fn positions(logs: Seq<Log>) -> bool {
    forall|i: int| 0 <= i < logs.len() ==> sound(#[trigger] logs[i])
}

/// One row for each owner.
pub open spec fn unique(logs: Seq<Log>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < logs.len() ==> (#[trigger] logs[i]).owner != (#[trigger] logs[j]).owner
}

pub open spec fn inv(s: Server) -> bool {
    &&& tidy(s)
    &&& disjoint(s.grants@)
    &&& numbered(s.grants@, s.last)
    &&& positions(s.logs@)
    &&& unique(s.logs@)
    &&& s.waiters@.len() <= MAX_WAITERS
}

/// A change of `owner`'s is running.
pub open spec fn running(logs: Seq<Log>, owner: u64) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && logs[i].started > logs[i].applied
}

pub open spec fn live(s: Server, owner: u64, number: u64) -> bool {
    exists|i: int|
        0 <= i < s.grants@.len() && (#[trigger] s.grants@[i]).owner == owner && s.grants@[i].number
            == number
}

/// Every owner of a grant still has one.
pub open spec fn owners_kept(new: Seq<Grant>, old: Seq<Grant>) -> bool {
    forall|o: u64| has_owner(old, o) ==> #[trigger] has_owner(new, o)
}

/// Whether `grant` stands in the way of `who` reading, changing or moving
/// `node`.
pub open spec fn in_the_way(grant: Grant, who: u64, node: Seq<u64>, moves: bool) -> bool {
    (grant.owner != who && super::covers(grant.node@, node)) || (moves && super::covers(node, grant.node@))
}

impl Server {
    /// The table of an export nobody has owned anything on.
    pub fn new() -> (result: Server)
        ensures
            inv(result),
            result.last == 0,
    {
        Server {
            last: 0,
            grants: Vec::new(),
            logs: Vec::new(),
            floor: 0,
            recalled: Vec::new(),
            waiters: Vec::new(),
            cooled: Vec::new(),
            sleeping: Vec::new(),
            grace: false,
        }
    }
}

/// Decide one event.
pub fn step(s: Server, event: Event, now: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last >= s.last,
        // A grant in the new table was there before, or has a number never
        // given: a dropped number never comes back.
        forall|i: int|
            0 <= i < result.0.grants@.len() ==> s.grants@.contains(
                #[trigger] result.0.grants@[i],
            ) || result.0.grants@[i].number > s.last,
        // F3: nothing frees what a running change writes to.
        // Until its own last change finishes, that is.
        forall|owner: u64|
            running(s.logs@, owner) && !(event matches Event::Finished { owner: of, .. } && of.0
                == owner) ==> #[trigger] has_owner(result.0.grants@, owner),
        // A number that is not live for its sender moves nothing.
        event matches Event::Change { owner, number, .. } ==> (!live(s, owner.0, number.0) ==> result.0 == s
            && result.1 == (Reply::Stale { number: number.0 })),
        event matches Event::Sync { owner, number } ==> (!live(s, owner.0, number.0) ==> result.0 == s
            && result.1 == (Reply::Stale { number: number.0 })),
        event matches Event::Renew { owner, number } ==> (!live(s, owner.0, number.0) ==> result.0 == s
            && result.1 == (Reply::Stale { number: number.0 })),
        // A change is told to run only as the next position of a live sender,
        // never past a gap.
        result.1 matches Reply::Apply { seq } ==> (event matches Event::Change { owner, .. }
            && exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner.0 && seq
                == s.logs@[i].started + 1),
        result.1 matches Reply::Apply { seq } ==> (event matches Event::Change {
            owner,
            number,
            boot,
            seq: asked,
        } && asked == seq && live(s, owner.0, number.0) && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner.0
                && result.0.logs@[i].boot == boot && result.0.logs@[i].started == seq
                && result.0.logs@[i].applied < seq),
        // What is reported synced has run.
        result.1 matches Reply::Synced { upto } ==> (event matches Event::SyncDone { owner, .. }
            && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner.0 && upto
                == result.0.logs@[i].durable),
        // An access runs only with no grant in its way.
        result.1 is Admit ==> (event matches Event::Access { who, touched, moves }
            && forall|i: int, t: int|
            0 <= i < s.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] s.grants@[i],
                who.0,
                (#[trigger] touched@[t])@,
                moves,
            )),
{
    assert forall|owner: u64| running(s.logs@, owner) implies #[trigger] has_owner(s.grants@, owner) by {
        let i = choose|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && s.logs@[i].started
                > s.logs@[i].applied;
    }
    match event {
        Event::Grant { owner, boot, node, busy, revoked, room } => grant(
            s,
            Ask { owner: owner.0, boot, node, busy, revoked, room },
            now,
        ),
        Event::Access { who, touched, moves } => access(s, who.0, touched, moves, now),
        Event::Change { owner, boot, number, seq } => change(s, owner.0, boot, number.0, seq),
        Event::Finished { owner, seq, errno } => finished(s, owner.0, seq, errno),
        Event::Sync { owner, number } => sync(s, owner.0, number.0),
        Event::SyncDone { owner, upto } => sync_done(s, owner.0, upto),
        Event::Release { owner, number } => release(s, owner.0, number.0),
        Event::Renew { owner, number } => renew(s, owner.0, number.0),
        Event::Rejoin { owner, boot } => rejoin(s, owner.0, boot),
        Event::LeaseEnded { owner } => lease_ended(s, owner.0),
        Event::Restarted => (restart(s), Reply::Done),
        other => platform(s, other, now),
    }
}

}
