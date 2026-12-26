//! The server's side: grants, take back, the end of an owner and where each
//! holder's log stands.
//!
//! The server has no clock for leases: the one lease is State's, which says
//! [`Event::Lapsed`]. A lapsed owner keeps everything until somebody else is
//! in its way. The one time the table keeps is how long a recalled grant has
//! been waited for while its owner got nowhere ([`Stall`]).
//!
//! # How an owner ends
//!
//! Nothing but this takes a grant away: its own release; the platform says the
//! sandbox is gone ([`Event::OwnerEnded`]); somebody else is in the way of a
//! lapsed owner; somebody has waited a lease for a recalled grant and its
//! owner made no progress towards giving it back, or has waited
//! [`OVERDUE_LEASES`] whatever it did; or grace ends and it has not said
//! HELLO. An owner that ends
//! keeps its grants until no change of it is running and what ran is durable.
//!
//! A new boot's grants from before are recalled, not dropped: it releases each
//! once nothing of its tail is left to send under it, and a change resent
//! late never meets a number that has gone.
//!
//! The caller's contract:
//! * `grants`, `last`, `floor` and each log's `principal`, `boot`,
//!   `failed` and `unsaved` are on disk before the reply of the
//!   step that changed them is sent, and so is `durable`, in the table or in
//!   the owner's mark ([`redo::reloaded`](super::redo::reloaded));
//! * the first call on a holder's connection is HELLO, under a principal the
//!   server attests; no other call of an owner is passed on before it, nor
//!   one of another principal's;
//! * [`Reply::Apply`] names one change to run. It runs them one at a time, in
//!   position order, and says [`Event::Finished`] for each. After one fails it
//!   runs none of the rest. One that could not run for the machine's trouble
//!   is [`Event::Postponed`] instead: it is told to run again when the holder
//!   sends it again;
//! * running a change and recording that it finished are one atomic step, or
//!   the change is idempotent (`redo`);
//! * on [`Reply::Flush`] it makes the volume durable, outside the table's
//!   lock, then says [`Event::SyncDone`] with the same position, or
//!   [`Event::SyncFailed`]; a call answered so is then handled again;
//! * it keeps sending a recall for every number in [`Server::recalled`];
//! * it tells each owner in [`Out::proceed`] to ask again;
//! * it need not say [`Event::Gone`] (the server's shell does not): a waiter
//!   that stops asking is forgotten after a lease;
//! * the platform says [`Event::Woke`] for every sleep it announced, whether or
//!   not that holder ran again.
//!
//! What Verus holds it to, with no bound on the history:
//! * no two grants overlap, so no node ever has two owners;
//! * an access to a node whose folder is not known runs only with no grant
//!   but the caller's own;
//! * no folder is lent that a running move or remove is at, above or below, or
//!   while a node in use has a folder that is not known;
//! * an owner with a change running keeps its grants, whatever happens;
//! * a grant goes only for one of the reasons above ([`may_drop_at`]), and
//!   everybody waiting for something it covered is told to ask again;
//! * nothing is kept about an owner that holds nothing: a recalled number is a
//!   live grant's and a log is a grant holder's (a waiter goes when it is
//!   served, gone or has stopped asking), and there are at most
//!   [`MAX_GRANTS`] grants, [`MAX_WAITERS`] waiters and [`MAX_COOLED`] places
//!   contended lately;
//! * one client holds at most [`CLIENT_GRANTS`] of them, under however many
//!   owner ids it asks, and a client under that is never refused for its share
//!   ([`refused_for`]); and no grant leaves its client's grants keeping more
//!   than half of what is free;
//! * there are at most [`MAX_LOGS`] logs and [`MAX_CHAINS`] folders in the
//!   grants' chains, so that a saved table has a largest size;
//! * `durable <= applied <= started`: a change counts as applied only once it
//!   has run, and as saved only once the volume says so;
//! * a sync asked up to a position is not answered with less;
//! * every number is given once, restarts included;
//! * a change, adoption or renewal under a number that is not live for its
//!   sender does nothing and is answered [`Reply::Stale`];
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
#[cfg(verus_keep_ghost)]
use super::room::fits;
use super::room::{Disk, Promise, Taken, cut_flush, topped};
#[cfg(verus_keep_ghost)]
use super::room::{capped, kept_by};
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Boot, GrantId, Millis, Node, OwnerId, Position, Principal};

mod access;
#[cfg(verus_keep_ghost)]
pub use access::clear_of;
pub use access::{clear, moves_below};
mod cooling;
mod end;
mod grant;
mod lend;
mod list;
mod log;
mod names;
#[cfg(verus_keep_ghost)]
pub use names::queued_as;
mod overdue;
mod tidy;

pub use grant::Reason;
#[cfg(verus_keep_ghost)]
pub use grant::refused_for;
pub use lend::{Look, bars, lend, prefix, used_to};
pub use overdue::{OVERDUE_LEASES, Stall};
#[cfg(verus_keep_ghost)]
pub use overdue::{grant_overdue, holds, late, overdue};

#[cfg(verus_keep_ghost)]
pub use lend::{free, none_free};

use access::{access, platform};
use end::{grace_over, hello, lapsed, owner_ended, sync_done, sync_failed};
use grant::{Ask, grant};
#[cfg(verus_keep_ghost)]
use list::holding_kept;
use log::{adopt, change, finished, postponed, release, renew, restart, sync};
use names::{claimed, dropped, named, queued};

verus! {

/// The most grants one export has. Every access walks them all
/// (`tests/ownership_rows.rs` asserts what that costs at this many).
pub const MAX_GRANTS: usize = 1024;

/// The most grants one client (the principal of its session) holds, all its
/// owners together, so that no one client takes the export's grants from the
/// others. A sixteenth of [`MAX_GRANTS`].
pub const CLIENT_GRANTS: usize = 64;

/// The most requests remembered as waiting. Past it they wait all the same.
pub const MAX_WAITERS: usize = 4096;
/// The most logs a table holds: those of owners with a grant, and those of
/// owners that gave theirs back and have not gone.
pub const MAX_LOGS: usize = 4096;
/// The most folders all grants' chains have together. With [`MAX_GRANTS`] and
/// [`MAX_LOGS`] it bounds what a saved table takes.
pub const MAX_CHAINS: usize = 1 << 20;
/// Places contended lately that are told apart; past that, those closest
/// together are one folder.
pub const MAX_COOLED: usize = 64;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Grant {
    pub number: GrantId,
    pub owner: OwnerId,
    /// Who the owner belongs to, as its log says.
    pub principal: Principal,
    pub node: Node,
}

/// Why nothing more of a log is applied.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Failure {
    /// The change that did not run.
    pub position: Position,
    pub errno: u32,
}

/// Where one owner's log stands here.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Log {
    pub owner: OwnerId,
    /// Who the owner belongs to.
    pub principal: Principal,
    /// The boot of the guest whose changes are taken.
    pub boot: Boot,
    /// Told to run.
    pub started: Position,
    /// Ran.
    pub applied: Position,
    /// Ran, and on the volume for good.
    pub durable: Position,
    pub failed: Option<Failure>,
    /// The volume could not be flushed: nothing past `durable` ever will be.
    pub unsaved: bool,
    /// It ends once nothing is running and what ran is durable.
    pub ending: bool,
    /// State's lease of it ran out.
    pub lapsed: bool,
    /// Since when it is overdue: it is told nothing that lets it answer alone,
    /// and a lease later it is as one that lapsed. There is no way back. Not
    /// durable.
    pub fenced: Option<Millis>,
    /// It has said HELLO since the server started.
    pub heard: bool,
    /// Someone of this owner waits for this much to have run.
    pub asked: Position,
    /// A flush its SYNC asked for is out: one at a time.
    pub flushing: bool,
    /// What a restarted server still needs of its holder before the log runs.
    pub names: Names,
    /// It has had a slot for its NAMES since the server started: from then on
    /// a wait for one counts against it like any other ([`Event::Queued`]).
    pub seated: bool,
}

/// Where a log stands with the names a restarted server asks for. A change is
/// refused while they are wanted ([`Reply::NamesWanted`]), and HELLO says
/// restarted until a change has been told to run, so a holder refused is
/// always one that HELLO tells to send them.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Names {
    /// Nothing is wanted: there was no restart, or the log runs again.
    Done,
    /// The holder is to send them: after a restart, or once what was made of
    /// them was dropped.
    Wanted,
    /// They are looked up, and no change has been told to run yet.
    Given,
}

/// An owner that announced a sleep, and the boot it did so in.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Sleeper {
    pub owner: OwnerId,
    pub boot: Boot,
}

/// `owner` is among `sleeping`.
pub open spec fn asleep(sleeping: Seq<Sleeper>, owner: OwnerId) -> bool {
    exists|i: int| 0 <= i < sleeping.len() && (#[trigger] sleeping[i]).owner == owner
}

/// Someone told to wait. No grant is made over it until it is served.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Waiter {
    pub who: OwnerId,
    pub node: Node,
    /// It waits to move or remove it, and all below it.
    pub moves: bool,
    /// It has stopped asking if it has not asked again by then.
    pub until: Millis,
}

/// A place another one touched: no folder that holds it is lent until `until`,
/// and with `whole` nothing below it either.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Cooled {
    pub node: Node,
    pub whole: bool,
    pub until: Millis,
}

/// One export's ownership table.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct Server {
    /// The last number given. Durable.
    pub last: GrantId,
    /// Durable.
    pub grants: Vec<Grant>,
    pub logs: Vec<Log>,
    /// Where a new log starts: no dropped one had got further. Durable.
    pub floor: Position,
    /// Numbers being taken back.
    pub recalled: Vec<GrantId>,
    pub waiters: Vec<Waiter>,
    pub cooled: Vec<Cooled>,
    /// The recalled grants somebody waits for. Not durable.
    pub stalls: Vec<Stall>,
    /// What is left of the room of each grant. A table keeps it.
    pub rooms: Vec<Promise>,
    /// What the changes not yet saved took of it, a row a grant at most: a
    /// restart runs them again. Not durable, the saved figures count it.
    pub taken: Vec<Taken>,
    /// Owners that announced a sleep, and have not been heard of since from a
    /// later boot.
    pub sleeping: Vec<Sleeper>,
    /// After a restart, until clients have reclaimed their state.
    pub grace: bool,
    /// State's lease: how long a waiter is remembered without asking again.
    pub lease: Millis,
}

/// What happened.
#[derive(Debug)]
pub enum Event {
    /// HELLO: who this is and the boot of its guest.
    Hello { owner: OwnerId, principal: Principal, boot: Boot },
    /// A holder asks to own the folder `chain` ends in, or one above it.
    Grant {
        owner: OwnerId,
        principal: Principal,
        boot: Boot,
        chain: Node,
        /// Every node a request is running on, the asker's own included. The
        /// caller may list more here and in `held`. One whose folder is not
        /// known is the empty chain.
        busy: Vec<Node>,
        /// Every node that another client has open, locked or delegated.
        held: Vec<Node>,
        /// Every node that a move or remove admitted by [`Event::Access`] is
        /// still running on.
        moving: Vec<Node>,
        /// Every folder in which a running request takes a name away. What
        /// that name shows may change until it has run.
        taking: Vec<Node>,
        /// The owner has locks or other state that was revoked and that it
        /// has not freed yet: it must hear of that before it answers alone.
        revoked: bool,
        /// A move or remove ended since `chain` and `held` were read: they
        /// may be where nothing is any more.
        stale: bool,
        /// What the volume has free, what is promised included.
        free: Disk,
    },
    /// A client that answers nothing itself, or a holder outside its grants,
    /// is about to read or change these nodes.
    Access {
        who: OwnerId,
        touched: Vec<Node>,
        /// The request moves or removes what it touches.
        moves: bool,
        /// A name was taken away since `touched` was read: what is moved or
        /// removed may be something else by now.
        stale: bool,
    },
    /// Change number `seq` of `owner`'s log, made under grant `number`.
    Change {
        owner: OwnerId,
        boot: Boot,
        number: GrantId,
        seq: Position,
        /// The most it takes of the volume ([`super::room::takes`]).
        took: Disk,
    },
    /// Change `seq` ran, or could not. One that ran under grant `took.0` took
    /// `took.1` of the volume: that much less is kept for the grant, in the
    /// same step that counts the change as run.
    Finished { owner: OwnerId, seq: Position, errno: Option<u32>, took: Option<(GrantId, Disk)> },
    /// The holder of grant `number` is about to be told what is kept for it,
    /// with `free` on the volume: what it spent is set aside again as far as
    /// there is room ([`super::room::topped`]). It is on disk before the
    /// holder hears of it.
    Topped { number: GrantId, free: Disk },
    /// Change `seq` was told to run and did not: the server's machine is in
    /// trouble (no room, no memory, no files) and nothing of the change is
    /// done, or running it again is the same as running it once. The position
    /// is not taken: the holder sends it again.
    Postponed { owner: OwnerId, seq: Position },
    /// The holder wants everything up to `upto` to be durable.
    Sync { owner: OwnerId, upto: Position },
    /// The volume holds everything up to `upto` for good.
    SyncDone { owner: OwnerId, upto: Position },
    /// The volume could not be flushed.
    SyncFailed { owner: OwnerId },
    /// The holder gives the opens and locks under a grant to the server.
    Adopt { owner: OwnerId, number: GrantId },
    /// A page of ADOPT gave the server an open or a lock it did not have.
    HandedOver { owner: OwnerId },
    /// The holder gives a grant back; all its changes are durable.
    Release { owner: OwnerId, number: GrantId },
    /// Whether the grant is live.
    Renew { owner: OwnerId, number: GrantId },
    /// State: the owner's lease ran out. It may yet come back.
    Lapsed { owner: OwnerId },
    /// The platform: the sandbox is gone and will not run again.
    OwnerEnded { owner: OwnerId },
    /// The platform: the holder is about to sleep, be copied or snapshotted.
    WillSleep { owner: OwnerId, boot: Boot },
    Woke { owner: OwnerId },
    /// A client that was waiting has gone.
    Gone { who: OwnerId },
    Restarted,
    /// The names `owner` sent are looked up.
    Named { owner: OwnerId },
    /// What was made of `owner`'s names is dropped: it sends them again.
    Dropped { owner: OwnerId },
    /// `owner` has a slot for its names.
    Claimed { owner: OwnerId },
    /// `owner` asked for a slot for its names and was put in the line, behind
    /// other sandboxes.
    Queued { owner: OwnerId },
    GraceOver,
    /// Time passed.
    Tick,
}

/// What to answer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Reply {
    /// The first `depth` nodes of the chain are lent; `upto` is where the
    /// holder's log stands here.
    Granted { number: GrantId, depth: usize, upto: Position, room: Disk },
    /// No grant, for one reason that holds: carry on with plain NFS.
    Refused(Reason),
    /// The access may run.
    Admit,
    /// NFS4ERR_DELAY.
    Wait,
    /// Read what the names show again and ask again.
    Again,
    /// Run change `seq`.
    Apply { seq: Position },
    /// Change `seq` is next and takes more than its grant has left: it is not
    /// run, and is to be finished as failed for want of room.
    NoRoom { seq: Position },
    /// The change is not told to run now; this many have run.
    Position { upto: Position },
    /// Make the volume durable for `owner` and say how it went.
    Flush { owner: OwnerId, upto: Position },
    Synced { upto: Position },
    /// HELLO taken: this much of the owner's log is here. With `restarted` the
    /// server restarted and none of its changes has run since: it wants the
    /// names of the holder's log first.
    Greeted { boot: Boot, upto: Position, restarted: bool },
    /// The change is not run: the server wants the names of the holder's log
    /// first, and HELLO says restarted.
    NamesWanted,
    /// HELLO of an owner nothing is held for: a new log would start at `upto`.
    Unknown { boot: Boot, upto: Position },
    /// The owner is somebody else's.
    NotYours,
    Adopted { number: GrantId },
    Released { number: GrantId },
    Renewed { number: GrantId },
    /// This change could not run, and none after it will.
    Failed { position: Position, errno: u32 },
    Stale { number: GrantId },
    Done,
}

/// A step's answer: the reply to the caller, and who else may ask again.
#[derive(Debug)]
pub struct Out {
    pub reply: Reply,
    pub proceed: Vec<OwnerId>,
}

pub open spec fn disjoint(grants: Seq<Grant>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < grants.len() ==> !super::overlapping(
            (#[trigger] grants[i]).node@,
            (#[trigger] grants[j]).node@,
        ) && grants[i].number != grants[j].number
}

pub open spec fn numbered(grants: Seq<Grant>, last: GrantId) -> bool {
    forall|i: int| 0 <= i < grants.len() ==> (#[trigger] grants[i]).number.0 <= last.0
}

/// Every grant of `new` was already in `old`.
pub open spec fn kept(new: Seq<Grant>, old: Seq<Grant>) -> bool {
    forall|i: int| 0 <= i < new.len() ==> old.contains(#[trigger] new[i])
}

/// How many of `grants` are `client`'s.
pub open spec fn holding(grants: Seq<Grant>, client: Principal) -> int
    decreases grants.len(),
{
    if grants.len() == 0 {
        0
    } else {
        holding(grants.drop_last(), client) + if grants.last().principal == client {
            1int
        } else {
            0int
        }
    }
}

/// No client holds more than its share.
pub open spec fn shared(grants: Seq<Grant>) -> bool {
    forall|client: Principal| #[trigger] holding(grants, client) <= CLIENT_GRANTS
}

pub open spec fn has_owner(grants: Seq<Grant>, owner: OwnerId) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).owner == owner
}

pub open spec fn numbers(grants: Seq<Grant>, number: GrantId) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == number
}

/// Every row about an owner belongs to a live grant.
pub open spec fn tidy(s: Server) -> bool {
    &&& forall|i: int| 0 <= i < s.recalled@.len() ==> numbers(s.grants@, #[trigger] s.recalled@[i])
    &&& forall|i: int| 0 <= i < s.stalls@.len() ==> numbers(s.grants@, #[trigger] s.stalls@[i].number)
    // Whoever has a change under way holds something.
    &&& forall|i: int|
        0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).started.0 > s.logs@[i].applied.0
            ==> has_owner(s.grants@, s.logs@[i].owner)
}

/// A log row outlives its grants: it says which boot the owner is at and how
/// far its changes got. It goes once the owner is over and what ran is
/// durable.
pub open spec fn needed(grants: Seq<Grant>, log: Log) -> bool {
    has_owner(grants, log.owner) || log.started.0 == log.applied.0 && !(log.ending
        && log.durable.0 == log.applied.0)
}

/// What every log row keeps.
pub open spec fn sound(log: Log) -> bool {
    &&& log.durable.0 <= log.applied.0 <= log.started.0
    // Nothing of a holder that has not said HELLO is under way.
    &&& !log.heard ==> log.durable == log.started
}

pub open spec fn positions(logs: Seq<Log>) -> bool {
    forall|i: int| 0 <= i < logs.len() ==> sound(#[trigger] logs[i])
}

/// One row for each owner.
pub open spec fn unique(logs: Seq<Log>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < logs.len() ==> (#[trigger] logs[i]).owner != (#[trigger] logs[j]).owner
}

/// The folders in the chains of `grants`.
pub open spec fn folders(grants: Seq<Grant>) -> int
    decreases grants.len(),
{
    if grants.len() == 0 {
        0
    } else {
        folders(grants.drop_last()) + grants.last().node@.len()
    }
}

pub open spec fn inv(s: Server) -> bool {
    &&& folders(s.grants@) <= MAX_CHAINS
    &&& s.logs@.len() <= MAX_LOGS
    &&& tidy(s)
    &&& disjoint(s.grants@)
    &&& numbered(s.grants@, s.last)
    &&& positions(s.logs@)
    &&& unique(s.logs@)
    &&& s.waiters@.len() <= MAX_WAITERS
    &&& s.cooled@.len() <= MAX_COOLED
}

/// A change of `owner`'s is running.
pub open spec fn running(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && logs[i].started.0
            > logs[i].applied.0
}

pub open spec fn live(s: Server, owner: OwnerId, number: GrantId) -> bool {
    exists|i: int|
        0 <= i < s.grants@.len() && (#[trigger] s.grants@[i]).owner == owner && s.grants@[i].number
            == number
}

/// Whether `grant` stands in the way of `who` reading, changing or moving
/// `node`.
pub open spec fn in_the_way(grant: Grant, who: OwnerId, node: Seq<super::NodeId>, moves: bool) -> bool {
    (grant.owner != who && (node.len() == 0 || super::covers(grant.node@, node))) || (moves
        && super::covers(node, grant.node@))
}

/// HELLO of `owner` says restarted.
pub open spec fn replaying(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && !(logs[i].names is Done)
}

/// A change of `owner`'s is refused until it has sent its names.
pub open spec fn wants(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && logs[i].names is Wanted
}

/// The owner's row says it lapsed, or is already ending.
pub open spec fn gone_quiet(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && (logs[i].lapsed
            || logs[i].ending)
}

/// `owner` is overdue: nothing renews it.
pub open spec fn fenced(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && logs[i].fenced is Some
}

/// The row has been overdue for a lease: whatever its owner was last told has
/// run out.
pub open spec fn row_over(log: Log, now: Millis, lease: Millis) -> bool {
    log.fenced matches Some(since) && overdue::ago(since, now) >= lease.0
}

pub open spec fn fenced_out(logs: Seq<Log>, owner: OwnerId, now: Millis, lease: Millis) -> bool {
    exists|i: int|
        0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && row_over(logs[i], now, lease)
}

pub open spec fn ending(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int| 0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && logs[i].ending
}

pub open spec fn failed(logs: Seq<Log>, owner: OwnerId) -> bool {
    exists|i: int| 0 <= i < logs.len() && (#[trigger] logs[i]).owner == owner && logs[i].failed is Some
}

/// Somebody else waits for something one of `owner`'s grants covers.
pub open spec fn rival(s: Server, owner: OwnerId) -> bool {
    exists|g: int, w: int|
        0 <= g < s.grants@.len() && 0 <= w < s.waiters@.len() && (#[trigger] s.grants@[g]).owner
            == owner && (#[trigger] s.waiters@[w]).who != owner && super::overlapping(
            s.waiters@[w].node@,
            s.grants@[g].node@,
        )
}

/// The one table of endings.
pub open spec fn may_drop(s: Server, event: Event, grant: Grant) -> bool {
    match event {
        Event::Release { owner, number } => grant.owner == owner && grant.number == number,
        Event::OwnerEnded { owner } => grant.owner == owner,
        Event::Lapsed { owner } => grant.owner == owner && (rival(s, owner) || ending(s.logs@, owner)),
        Event::Access { who, .. } => grant.owner != who && gone_quiet(s.logs@, grant.owner),
        Event::Finished { owner, errno, .. } => grant.owner == owner && (errno is Some || ending(
            s.logs@,
            owner,
        )),
        Event::SyncFailed { owner } => grant.owner == owner,
        Event::SyncDone { owner, .. } => grant.owner == owner && ending(s.logs@, owner),
        Event::Hello { owner, .. } => grant.owner == owner && failed(s.logs@, owner),
        _ => false,
    }
}

/// The third way of a rival's: the owner of `grant` lives, has had its time
/// to give back what somebody waits for, and has not been renewed for a lease
/// since.
pub open spec fn may_drop_at(s: Server, event: Event, now: Millis, grant: Grant) -> bool {
    may_drop(s, event, grant) || (event matches Event::Access { who, .. } && grant.owner != who
        && fenced_out(s.logs@, grant.owner, now, s.lease))
}

/// Everybody waiting for something a dropped grant covered is told.
pub open spec fn told(old_s: Server, new_grants: Seq<Grant>, proceed: Seq<OwnerId>) -> bool {
    forall|g: int, w: int|
        0 <= g < old_s.grants@.len() && 0 <= w < old_s.waiters@.len() && !new_grants.contains(
            #[trigger] old_s.grants@[g],
        ) && (#[trigger] old_s.waiters@[w]).who != old_s.grants@[g].owner && super::overlapping(
            old_s.waiters@[w].node@,
            old_s.grants@[g].node@,
        ) ==> proceed.contains(old_s.waiters@[w].who)
}

/// Every grant not in `new` was one [`may_drop`].
pub open spec fn explained(s: Server, event: Event, new: Seq<Grant>) -> bool {
    forall|i: int|
        0 <= i < s.grants@.len() && !new.contains(#[trigger] s.grants@[i]) ==> may_drop(
            s,
            event,
            s.grants@[i],
        )
}

/// Every grant not in `new` was one [`may_drop_at`].
pub open spec fn explained_at(s: Server, event: Event, now: Millis, new: Seq<Grant>) -> bool {
    forall|i: int|
        0 <= i < s.grants@.len() && !new.contains(#[trigger] s.grants@[i]) ==> may_drop_at(
            s,
            event,
            now,
            s.grants@[i],
        )
}

impl Server {
    /// Whether a change of `owner`'s is refused for want of its names. Only
    /// where HELLO says restarted, so that whoever is refused and says HELLO
    /// is told to send them.
    pub fn wants_names(&self, owner: OwnerId) -> (result: bool)
        ensures
            result == wants(self.logs@, owner),
            result ==> replaying(self.logs@, owner),
    {
        let mut i: usize = 0;
        while i < self.logs.len()
            invariant
                i <= self.logs@.len(),
                forall|k: int|
                    0 <= k < i ==> (#[trigger] self.logs@[k]).owner != owner
                        || !(self.logs@[k].names is Wanted),
            decreases self.logs@.len() - i,
        {
            if self.logs[i].owner.0 == owner.0 && matches!(self.logs[i].names, Names::Wanted) {
                assert(self.logs@[i as int].owner == owner);
                return true;
            }
            i += 1;
        }
        false
    }

    /// Whether `owner` is in a restart's NAMES round: see [`Reply::Greeted`].
    pub fn replaying(&self, owner: OwnerId) -> (result: bool)
        ensures
            result == replaying(self.logs@, owner),
    {
        let mut i: usize = 0;
        while i < self.logs.len()
            invariant
                i <= self.logs@.len(),
                forall|k: int|
                    0 <= k < i ==> (#[trigger] self.logs@[k]).owner != owner
                        || self.logs@[k].names is Done,
            decreases self.logs@.len() - i,
        {
            if self.logs[i].owner.0 == owner.0 && !matches!(self.logs[i].names, Names::Done) {
                assert(self.logs@[i as int].owner == owner);
                return true;
            }
            i += 1;
        }
        false
    }

    /// The table of an export nobody has owned anything on.
    pub fn new(lease: Millis) -> (result: Server)
        ensures
            inv(result),
            result.last.0 == 0,
    {
        Server::after(lease, GrantId(0))
    }

    /// The same, for one that may have had a table and lost it: holders still
    /// remember its numbers, so `given` is past any it can have given.
    pub fn after(lease: Millis, given: GrantId) -> (result: Server)
        ensures
            inv(result),
            result.last == given,
    {
        Server {
            last: given,
            grants: Vec::new(),
            logs: Vec::new(),
            floor: Position(0),
            recalled: Vec::new(),
            waiters: Vec::new(),
            cooled: Vec::new(),
            stalls: Vec::new(),
            rooms: Vec::new(),
            taken: Vec::new(),
            sleeping: Vec::new(),
            grace: false,
            lease,
        }
    }
}

fn out(result: (Server, Reply)) -> (r: (Server, Out))
    ensures
        r.0 == result.0,
        r.1.reply == result.1,
        r.1.proceed@.len() == 0,
{
    (result.0, Out { reply: result.1, proceed: Vec::new() })
}

/// Decide one event.
pub fn step(s: Server, event: Event, now: Millis) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last.0 >= s.last.0,
        // No client comes to hold more than its share, and a grant is made
        // only to one under it.
        shared(s.grants@) ==> shared(result.0.grants@),
        result.1.reply is Granted ==> (event matches Event::Grant { principal, .. } && holding(
            s.grants@,
            principal,
        ) < CLIENT_GRANTS),
        result.1.reply matches Reply::Granted { room, .. } ==> (event matches Event::Grant {
            principal,
            free,
            ..
        } && room.blocks + capped(kept_by(s.grants@, s.rooms@, principal).0) <= free.blocks / 2
            && room.inodes + capped(kept_by(s.grants@, s.rooms@, principal).1) <= free.inodes / 2),
        // A grant in the new table was there before, or has a number never
        // given: a dropped number never comes back.
        forall|i: int|
            0 <= i < result.0.grants@.len() ==> s.grants@.contains(
                #[trigger] result.0.grants@[i],
            ) || result.0.grants@[i].number.0 > s.last.0,
        // Grants go only as the one table of endings says, and those waiting
        // hear of it.
        explained_at(s, event, now, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        // Nothing frees what a running change writes to, until its own last
        // change finishes.
        forall|owner: OwnerId|
            running(s.logs@, owner) && !(event matches Event::Finished { owner: of, .. } && of
                == owner) ==> #[trigger] has_owner(result.0.grants@, owner),
        // A number that is not live for its sender moves nothing.
        event matches Event::Change { owner, number, .. } ==> (!live(s, owner, number) ==> result.0 == s
            && result.1.reply == (Reply::Stale { number })),
        event matches Event::Adopt { owner, number } ==> (!live(s, owner, number) ==> result.0 == s
            && result.1.reply == (Reply::Stale { number })),
        event matches Event::Renew { owner, number } ==> (!live(s, owner, number) ==> result.0 == s
            && result.1.reply == (Reply::Stale { number })),
        // Saying it lives gets an owner no more time.
        event is Renew ==> result.0.stalls == s.stalls,
        // A change is refused for its names only where HELLO says restarted.
        event matches Event::Change { owner, .. } ==> (result.1.reply is NamesWanted ==> wants(
            s.logs@,
            owner,
        ) && replaying(s.logs@, owner)),
        result.1.reply is Apply ==> (event matches Event::Change { owner, .. } && !wants(
            s.logs@,
            owner,
        )),
        // Names dropped are wanted again.
        event matches Event::Dropped { owner } ==> forall|k: int|
            0 <= k < result.0.logs@.len() && (#[trigger] result.0.logs@[k]).owner == owner
                ==> result.0.logs@[k].names is Wanted,
        event matches Event::Queued { owner } ==> queued_as(s, result.0, owner, now),
        // GRANT and RENEW are the only answers that let a holder answer alone
        // for longer, and neither is given to an overdue one.
        result.1.reply is Renewed ==> (event matches Event::Renew { owner, .. } && !fenced(
            s.logs@,
            owner,
        )),
        result.1.reply is Granted ==> (event matches Event::Grant { owner, .. } && !fenced(
            s.logs@,
            owner,
        )),
        // A change is told to run only as the next position of a live sender,
        // never past a gap.
        result.1.reply matches Reply::Apply { seq } ==> (event matches Event::Change {
            owner,
            number,
            boot,
            seq: asked,
            took,
        } && asked == seq && fits(s.rooms@, number, took) && live(s, owner, number) && (exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && seq.0
                == s.logs@[i].started.0 + 1) && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner
                && result.0.logs@[i].boot == boot && result.0.logs@[i].started == seq
                && result.0.logs@[i].applied.0 < seq.0),
        // A sync is not answered with less than was asked, and what is
        // reported synced has run.
        event matches Event::Sync { upto: asked, .. } ==> (result.1.reply matches Reply::Flush {
            upto,
            ..
        } ==> upto.0 >= asked.0),
        result.1.reply matches Reply::Synced { upto } ==> (event matches Event::SyncDone {
            owner,
            ..
        } && exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && upto.0
                <= s.logs@[i].applied.0),
        // A folder lent is apart from every running move, and nothing in use
        // may be anywhere.
        result.1.reply matches Reply::Granted { depth, .. } ==> (event matches Event::Grant {
            chain,
            busy,
            held,
            moving,
            ..
        } && (forall|k: int| 0 <= k < held@.len() ==> (#[trigger] held@[k])@.len() > 0) && (forall|k: int|
            0 <= k < moving@.len() ==> !super::overlapping(
                (#[trigger] moving@[k])@,
                chain@.subrange(0, depth as int),
            )) && forall|k: int| 0 <= k < busy@.len() ==> (#[trigger] busy@[k])@.len() > 0),
        // An access runs only with no grant in its way.
        result.1.reply is Admit ==> (event matches Event::Access { who, touched, moves, stale }
            && !stale && forall|i: int, t: int|
            0 <= i < result.0.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] result.0.grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            )),
{
    assert forall|owner: OwnerId| running(s.logs@, owner) implies #[trigger] has_owner(s.grants@, owner) by {
        let i = choose|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && s.logs@[i].started.0
                > s.logs@[i].applied.0;
    }
    assert(explained(s, event, s.grants@)) by {
        assert forall|i: int| 0 <= i < s.grants@.len() implies s.grants@.contains(
            #[trigger] s.grants@[i],
        ) by {}
    }
    let ghost before = s.grants@;
    let ghost happened = event;
    assert(kept(before, before)) by {
        assert forall|i: int| 0 <= i < before.len() implies before.contains(
            #[trigger] before[i],
        ) by {}
    }
    let result = match event {
        Event::Hello { owner, principal, boot } => hello(s, owner, principal, boot),
        Event::Grant { owner, principal, boot, chain, busy, held, moving, taking, revoked, stale, free } => {
            let ask = Ask { owner, principal, boot, chain, busy, held, moving, taking, revoked, stale, free };
            let ghost asked = ask;
            let made = grant(s, ask, now);
            proof {
                if made.1 is Granted {
                    let lent = asked.chain@.subrange(0, made.1->depth as int);
                    assert forall|k: int| 0 <= k < asked.moving@.len() implies !super::overlapping(
                        (#[trigger] asked.moving@[k])@,
                        lent,
                    ) by {}
                    assert forall|k: int| 0 <= k < asked.busy@.len() implies (
                    #[trigger] asked.busy@[k])@.len() > 0 by {}
                    assert forall|k: int| 0 <= k < asked.held@.len() implies (
                    #[trigger] asked.held@[k])@.len() > 0 by {}
                }
            }
            out(made)
        },
        Event::Access { who, touched, moves, stale } => access(s, who, touched, moves, stale, now),
        Event::Change { owner, boot, number, seq, took } => out(
            change(s, owner, boot, number, seq, took),
        ),
        Event::Finished { owner, seq, errno, took } => finished(s, owner, seq, errno, took, now),
        Event::Postponed { owner, seq } => out((postponed(s, owner, seq), Reply::Wait)),
        Event::Topped { number, free } => {
            let mut s = s;
            s.rooms = topped(&s.grants, &s.rooms, &s.recalled, number, free);
            out((s, Reply::Done))
        },
        Event::Sync { owner, upto } => out(sync(s, owner, upto)),
        Event::SyncDone { owner, upto } => sync_done(s, owner, upto),
        Event::SyncFailed { owner } => sync_failed(s, owner),
        Event::Adopt { owner, number } => out(adopt(s, owner, number)),
        Event::Release { owner, number } => release(s, owner, number),
        Event::Renew { owner, number } => out(renew(s, owner, number)),
        Event::Lapsed { owner } => lapsed(s, owner),
        Event::OwnerEnded { owner } => owner_ended(s, owner),
        Event::Restarted => out((restart(s), Reply::Done)),
        Event::Named { owner } => out((named(s, owner), Reply::Done)),
        Event::Dropped { owner } => out((dropped(s, owner), Reply::Done)),
        Event::Claimed { owner } => out((claimed(s, owner), Reply::Done)),
        Event::Queued { owner } => out((queued(s, owner, now), Reply::Done)),
        Event::GraceOver => grace_over(s),
        other => out(platform(s, other, now)),
    };
    proof {
        if !(happened is Grant) {
            assert(kept(result.0.grants@, before));
            assert forall|client: Principal| #[trigger] holding(result.0.grants@, client) <= holding(
                before,
                client,
            ) by {
                holding_kept(result.0.grants@, before, client);
            }
        }
    }
    // Every flush, whatever asked for it, saves what had run by now.
    let (server, out) = result;
    let mut server = server;
    if let Reply::Flush { owner, upto } = out.reply {
        server.taken = cut_flush(&server.taken, owner, upto);
    }
    (server, out)
}

}
