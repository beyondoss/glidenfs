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
//! * on [`Due::Adopt`] it gives every open file under the grant, and every
//!   listed lock under it or on a linked file, to the server, then says
//!   [`Event::Adopted`];
//! * a request answered [`Answer::After`] is sent once the server holds `upto`
//!   durably and ends with [`Event::Crossed`], also when it fails; asked again
//!   under the same [`Call::id`], it gets the same answer;
//! * once a call of such a request has run and another is still to be made, it
//!   says [`Event::Ran`] before it waits: a successor still sends the request
//!   to the server, and nothing is held back for it;
//! * the successor of a dead worker says [`Event::Unanswered`] with the
//!   requests that have no answer: the others are over;
//! * it names every lock it takes with an `id` it has not used before;
//! * it lends the guest kernel no name or attribute for longer than `lend`,
//!   none past `until`, and drops its cache of a node with the grant;
//! * [`Clock::now`] advances while the holder runs, and
//!   [`Clock::generation`] changes whenever the holder may have been stopped,
//!   restored or copied, before any program runs again. It reads both before
//!   every call and every send, and says [`Event::Woke`] when the platform has
//!   told it which it is, or that it is a copy if nobody will;
//! * on [`Tell::NewOwner`] it takes a new owner id before it sends anything,
//!   and delivers no reply meant for the old one. The log never starts again
//!   under an id the server may still get an old change for;
//! * it says [`Event::Expired`] when the server's lease refuses it;
//! * the names given for a call are every name the object has, and for a
//!   rename or link also the names it makes; `opened` is the grant the file
//!   was opened under;
//! * it sends what [`due`] lists until it is answered, and looks again after
//!   every event and at [`next_due`], never on a timer of its own.
//!
//! What Verus holds it to, with no bound on the history:
//! * the log is `base` durable changes followed by the entries, with no hole;
//! * `base` moves only on the server's word, so an fsync reported done is
//!   durable;
//! * an entry is sent only after it is written and only past `applied`;
//! * a call is answered alone only within two thirds of the lease, in the
//!   generation the holder was told about, with every name of the file under a
//!   grant, and not on a name a request at the server is about;
//! * under a grant that is being taken back only a write the guest kernel
//!   still holds is answered ([`WriteBack`]), and it is not refused for the take
//!   back: it is logged, so it is sent before the RETURN;
//! * nothing that changes state goes to the server ahead of the log, or
//!   without being held until it is done;
//! * lost changes are never reported as saved, and a lost holder stays lost,
//!   holding no grant, until [`Event::Cleared`];
//! * an entry leaves the log only once it is durable and its request has its
//!   answer ([`leaves`], [`sets_aside`]);
//! * a change that keeps a deleted file is answered alone only while the files
//!   the server last said it has room to keep, less every one logged since, are
//!   not used up;
//! * a grant with a file open under it is given back only once no write back
//!   is waited for ([`Event::Drained`]); every grant with none of its changes
//!   unsent, its opens and
//!   locks adopted, none of its locks still local, and every name lent under
//!   it run out;
//! * a grant refused while a lock is listed makes the holder lost;
//! * a grant's room for opens limits those held at once: an open takes a place
//!   and [`Event::Closed`] gives it back, and a successor counts them again
//!   from the opens it finds kept ([`Event::Opens`]);
//! * a folder is asked for only when [`may_ask`] says so.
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

#[cfg(verus_keep_ghost)]
use grants::less_kept;

use super::room::Disk;
#[cfg(verus_keep_ghost)]
use super::room::{capped, less};
use super::{Boot, CrossId, GrantId, LockId, Millis, Node, Position, is_covered};
use crate::status::{BADSESSION, DEADSESSION, STALE_CLIENTID};

mod call;
mod due;
mod grants;
mod keep;
mod life;
mod locks;
mod log;
mod room;

#[cfg(verus_keep_ghost)]
use super::covers;

pub use call::{Answer, CROSSINGS, Call, Kind, WriteBack, call, changing};
pub use due::{Due, Why, due, next_due};
pub use keep::{heard, leaves, named_by_handle, never_named, rolled_back, sets_aside, waits};
#[cfg(verus_keep_ghost)]
pub use log::owed;
pub use room::may_ask;
#[cfg(verus_keep_ghost)]
pub use room::{askable, held_under};

use grants::{
    adopted, counted, drained, give_back, granted, recall, refused, renewed, restarted, roomed,
};
use life::{cleared, expired, guest_restarted, rejoined, woke, worker_restarted};
use locks::{crossed, ran, unanswered};
use log::synced;
use room::{closed, recounted};

verus! {

/// One grant as the holder knows it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Held {
    pub number: GrantId,
    pub node: Node,
    /// When the server asked for it back: nothing more is answered under it.
    pub recalled: Option<Millis>,
    /// Its opens and locks are at the server.
    pub adopted: bool,
    /// No write back of the guest kernel is waited for before it goes back:
    /// all have been answered, or one cannot be answered here.
    pub drained: bool,
    /// What the server set aside for it: the most opens held at once, and of
    /// the rest what is left.
    pub room: Room,
    /// Opens held under it now.
    pub opens: u64,
}

/// Why a holder began to give a grant back.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Cause {
    /// It held as many opens as the grant has room for.
    OpensRoom,
    /// Another part of its room was used up.
    OtherRoom,
    /// A request of its own goes to the server past what is held.
    OwnCall,
    /// The server asked for it.
    Server,
}

/// How many grants were given back, by [`Cause`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Given {
    pub opens_room: u64,
    pub other_room: u64,
    pub own_call: u64,
    pub server: u64,
}

impl Given {
    /// All of them.
    pub fn total(&self) -> u64 {
        self.opens_room.saturating_add(self.other_room).saturating_add(self.own_call).saturating_add(
            self.server,
        )
    }

    fn count(self, cause: Cause) -> Given {
        let mut given = self;
        match cause {
            Cause::OpensRoom => given.opens_room = given.opens_room.saturating_add(1),
            Cause::OtherRoom => given.other_room = given.other_room.saturating_add(1),
            Cause::OwnCall => given.own_call = given.own_call.saturating_add(1),
            Cause::Server => given.server = given.server.saturating_add(1),
        }
        given
    }
}

/// The oldest and newest whole seconds since 1970 the server's file system
/// keeps: a time set outside them is the nearer of the two.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Times {
    pub oldest: i64,
    pub newest: i64,
}

/// What a grant is good for. A call that needs more than is left crosses.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Room {
    pub opens: u64,
    pub locks: u64,
    pub blocks: u64,
    pub inodes: u64,
}

pub open spec fn enough(grant: Held, cost: Room) -> bool {
    &&& grant.opens + cost.opens <= grant.room.opens
    &&& cost.locks <= grant.room.locks
    &&& cost.blocks <= grant.room.blocks
    &&& cost.inodes <= grant.room.inodes
}

/// The same grants: at most what is left of them, and a take back begun.
pub open spec fn same_held(new: Seq<Held>, old: Seq<Held>) -> bool {
    new.len() == old.len() && forall|i: int|
        0 <= i < new.len() ==> {
            &&& (#[trigger] new[i]).number == old[i].number
            &&& new[i].node == old[i].node
            &&& new[i].adopted == old[i].adopted
            &&& old[i].recalled is Some ==> new[i].recalled == old[i].recalled
            &&& old[i].drained ==> new[i].drained
        }
}

/// One change not yet durable at the server.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Entry {
    /// The grant it was made under.
    pub number: GrantId,
    pub bytes: u64,
    /// The file has several names, maybe under several grants.
    pub linked: bool,
    /// The server keeps a file for it: one deleted while open.
    pub keeps: bool,
    /// What it takes of its grant's room.
    pub takes: Disk,
}

/// A byte-range or whole-file lock taken without the server. Nobody else can
/// hold one that conflicts while the file is owned.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Lock {
    /// The holder's own name for it.
    pub id: LockId,
    /// The grant it was taken under.
    pub number: GrantId,
    /// The file has several names, maybe under several grants.
    pub linked: bool,
}

/// A request at the server beside the log. What it names is not answered here
/// until it is done.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Crossing {
    /// The program's request number: no two share one.
    pub id: CrossId,
    /// The server holds this much durably before the request is sent; the
    /// largest number: it never will.
    pub upto: Position,
    pub names: Vec<Node>,
}

/// One owner's holdings and log.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Holder {
    /// The highest grant number ever heard: nothing at or below it is new.
    pub seen: GrantId,
    /// The guest boot this holder runs in.
    pub boot: Boot,
    pub grants: Vec<Held>,
    /// Changes the server holds durably.
    pub base: Position,
    /// Changes the server is believed to have applied.
    pub applied: Position,
    /// Changes whose data is in place: these may be sent and answered.
    pub written: Position,
    /// Changes `base + 1 ..`, in the order they were made.
    pub entries: VecDeque<Entry>,
    /// The entries' bytes.
    pub bytes: u64,
    /// Locks taken here that only the grant still protects.
    pub locks: Vec<Lock>,
    pub crossings: Vec<Crossing>,
    /// Changes or locks were refused: every call fails until cleared.
    pub lost: bool,
    /// How often it has been lost: never goes back. A file opened when this
    /// was lower is gone for good, see [`gone`].
    pub losses: u64,
    /// The generation the holder was last told about.
    pub generation: u64,
    /// The length of the lease.
    pub lease: Millis,
    /// The longest a name is lent to the guest kernel.
    pub lend: Millis,
    /// Answer alone only before then.
    pub until: Millis,
    /// A grant asked for before then is not taken.
    pub since: Millis,
    /// Someone waits for `base` to reach this.
    pub wanted: Position,
    /// When the server last said what is durable.
    pub synced_at: Millis,
    /// The guest booted again and the server has not yet said so.
    pub rejoining: bool,
    /// Writers wait at this many entries.
    pub cap_entries: u64,
    /// And at this many bytes.
    pub cap_bytes: u64,
    /// Grants given back so far.
    pub given: Given,
    /// The volume's user and group ids are `0..ids`, as the last grant said.
    pub ids: u32,
    /// The times the volume keeps, as the last grant said.
    pub times: Times,
    /// How many more deleted files the server has room to keep for this
    /// owner, whichever of its grants they are deleted under.
    pub keeps: u64,
}

/// What the holder reads of time, with every call and event.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Clock {
    pub now: Millis,
    /// Changed by the platform at every resume and in every copy.
    pub generation: u64,
}

/// What a message asks of the shell.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Tell {
    Done,
    /// Tell the server the grant is given back.
    Release { number: GrantId },
    /// What the owner's id named is left to the original: take a new one.
    NewOwner,
}

/// What happened.
#[derive(Debug)]
pub enum Event {
    /// The server's grant of `node`, answering a request sent at `sent` in
    /// `generation`.
    Granted {
        number: GrantId,
        node: Node,
        upto: Position,
        sent: Millis,
        generation: u64,
        room: Room,
        ids: u32,
        times: Times,
        /// The deleted files the server can still keep, counted after `upto`
        /// was.
        keeps: u64,
    },
    /// The lease was renewed by a request sent at `sent` in `generation`.
    Renewed { sent: Millis, generation: u64 },
    /// The lease refuses this holder: it ran out.
    Expired { at: Millis },
    /// The server wants the grant back.
    Recalled { number: GrantId },
    /// The holder wants the server to have what is open under the grant.
    Yield { number: GrantId },
    /// An open taken under the grant is closed: say it once for each.
    Closed { number: GrantId },
    /// The server keeps `left` for the grant, counted when it had applied
    /// `upto` changes: it has set aside again what it could of what they took.
    Roomed { number: GrantId, upto: Position, left: Disk },
    /// The server restarted: HELLO said so. What it said is kept may not be.
    Restarted,
    /// The grants of every open kept, one entry an open: what a successor
    /// counts by.
    Opens { held: Vec<GrantId> },
    /// Every write back of the guest kernel begun by now is answered, or none
    /// more can be answered here.
    Drained { number: GrantId },
    /// Give back a recalled grant that has nothing left to do.
    GiveBack { number: GrantId },
    /// The server has the opens and locks under the grant.
    Adopted { number: GrantId },
    /// A request answered [`Answer::After`] is done.
    Crossed { id: CrossId },
    /// A call of the request at the server has run, and the worker waits to
    /// make the next one.
    Ran { id: CrossId },
    /// The requests a new worker found with no answer.
    Unanswered { held: Vec<CrossId> },
    /// The server has applied this many changes.
    Position { upto: Position },
    /// The server holds this many durably.
    Synced { upto: Position },
    Stale { number: GrantId },
    /// A change could not run at the server, and none after it will.
    Failed,
    /// HELLO of this boot was taken. The server takes a boot above its last
    /// only once it holds `upto` durably, and every new mount says one
    /// ([`boot_number`]).
    Greeted { boot: Boot, upto: Position },
    /// The server holds nothing for this owner.
    Unknown,
    /// The data of the changes up to this position is in place.
    Written { upto: Position },
    /// A program waits for this many changes to be durable.
    Wanted { upto: Position },
    /// The worker crashed and another took over the same memory.
    WorkerRestarted,
    /// The guest booted again with what its disk kept of the log.
    GuestRestarted { kept: Position, boot: Boot },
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

/// The entries past the first `upto` changes.
pub open spec fn past(h: Holder, upto: Position) -> Seq<Entry> {
    let from = if upto.0 - h.base.0 < h.entries@.len() {
        upto.0 - h.base.0
    } else {
        h.entries@.len() as int
    };
    h.entries@.subrange(from, h.entries@.len() as int)
}

/// The log's end.
pub open spec fn end(h: Holder) -> int {
    h.base.0 + h.entries@.len()
}

pub open spec fn inv(h: Holder) -> bool {
    &&& h.bytes == log::total(h.entries@)
    &&& h.base.0 <= h.applied.0 <= h.written.0 <= end(h)
    &&& end(h) <= u64::MAX
    &&& h.lost ==> h.grants@.len() == 0
    &&& named_once(h.crossings@)
}

pub open spec fn named_once(crossings: Seq<Crossing>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < crossings.len() ==> (#[trigger] crossings[i]).id != (#[trigger] crossings[j]).id
}

/// Some request at the server is named `id`.
pub open spec fn has_crossing(crossings: Seq<Crossing>, id: CrossId) -> bool {
    exists|i: int| 0 <= i < crossings.len() && (#[trigger] crossings[i]).id == id
}

/// What a crossing's position becomes: one up to `at_most` stays, or is
/// `kept`; a later one is `over`; one the server never gets stays so.
pub open spec fn remapped(upto: u64, at_most: u64, kept: Option<u64>, over: u64) -> u64 {
    if upto <= at_most {
        match kept {
            Some(to) => to,
            None => upto,
        }
    } else if upto == u64::MAX {
        upto
    } else {
        over
    }
}

/// `after` is `before` with every position [`remapped`].
pub open spec fn moved(
    before: Seq<Crossing>,
    after: Seq<Crossing>,
    at_most: u64,
    kept: Option<u64>,
    over: u64,
) -> bool {
    &&& after.len() == before.len()
    &&& forall|i: int|
        0 <= i < before.len() ==> (#[trigger] after[i]).id == before[i].id && after[i].names
            == before[i].names && after[i].upto.0 == remapped(before[i].upto.0, at_most, kept, over)
}

/// `after` is `before` with the request `id` naming nothing.
pub open spec fn ran_one(before: Seq<Crossing>, after: Seq<Crossing>, id: CrossId) -> bool {
    &&& after.len() == before.len()
    &&& forall|i: int|
        0 <= i < before.len() ==> (#[trigger] after[i]).id == before[i].id && after[i].upto
            == before[i].upto && if before[i].id == id {
            after[i].names@.len() == 0
        } else {
            after[i].names == before[i].names
        }
}

/// The same requests naming the same things, whatever their positions.
pub open spec fn same_crossings(before: Seq<Crossing>, after: Seq<Crossing>) -> bool {
    &&& after.len() == before.len()
    &&& forall|i: int|
        0 <= i < before.len() ==> (#[trigger] after[i]).id == before[i].id && after[i].names
            == before[i].names
}

pub(super) fn remap(crossings: Vec<Crossing>, at_most: u64, kept: Option<u64>, over: u64) -> (result:
    Vec<Crossing>)
    ensures
        moved(crossings@, result@, at_most, kept, over),
{
    let ghost before = crossings@;
    let mut crossings = crossings;
    let mut i: usize = 0;
    while i < crossings.len()
        invariant
            i <= crossings@.len(),
            crossings@.len() == before.len(),
            forall|k: int| i <= k < before.len() ==> #[trigger] crossings@[k] == before[k],
            forall|k: int|
                0 <= k < i ==> (#[trigger] crossings@[k]).id == before[k].id && crossings@[k].names
                    == before[k].names && crossings@[k].upto.0 == remapped(
                    before[k].upto.0,
                    at_most,
                    kept,
                    over,
                ),
        decreases crossings@.len() - i,
    {
        let mut crossing = crossings.remove(i);
        let upto = crossing.upto.0;
        if upto <= at_most {
            if let Some(to) = kept {
                crossing.upto = Position(to);
            }
        } else if upto != u64::MAX {
            crossing.upto = Position(over);
        }
        crossings.insert(i, crossing);
        i += 1;
    }
    crossings
}

/// No write back of the guest kernel is waited for before the grant goes: it
/// is drained, or nothing under it is open, and every page of a file was
/// written before its last close or unmapping.
pub open spec fn unwaited(grant: Held) -> bool {
    grant.drained || grant.opens == 0
}

/// A grant under which `node` may be answered alone.
pub open spec fn covered(grants: Seq<Held>, node: Seq<super::NodeId>) -> bool {
    exists|i: int|
        0 <= i < grants.len() && covers((#[trigger] grants[i]).node@, node) && grants[i].recalled is None
}

/// Whether a request at the server about `theirs` holds back a call on `mine`:
/// what is at or below a name of the request, and for a change also what is
/// above it.
pub open spec fn holds_back(theirs: Seq<Node>, mine: Seq<Node>, reads: bool) -> bool {
    exists|i: int, j: int|
        0 <= i < theirs.len() && 0 <= j < mine.len() && (covers(
            (#[trigger] theirs[i])@,
            (#[trigger] mine[j])@,
        ) || (!reads && covers(mine[j]@, theirs[i]@)))
}

/// Some request at the server holds back a call on `names`.
pub open spec fn crossed_by(crossings: Seq<Crossing>, names: Seq<Node>, reads: bool) -> bool {
    exists|i: int|
        0 <= i < crossings.len() && holds_back((#[trigger] crossings[i]).names@, names, reads)
}

impl Holder {
    /// An owner that holds nothing, with its lease, its lending time and its
    /// cap.
    pub fn new(lease: Millis, lend: Millis, cap_entries: u64, cap_bytes: u64, boot: Boot) -> (result:
        Holder)
        ensures
            inv(result),
            !result.lost,
            result.lease == lease,
            result.lend == lend,
    {
        Holder {
            seen: GrantId(0),
            boot,
            grants: Vec::new(),
            base: Position(0),
            applied: Position(0),
            written: Position(0),
            entries: VecDeque::new(),
            bytes: 0,
            locks: Vec::new(),
            crossings: Vec::new(),
            lost: false,
            losses: 0,
            generation: 0,
            lease,
            lend,
            until: Millis(0),
            since: Millis(0),
            wanted: Position(0),
            synced_at: Millis(0),
            rejoining: false,
            cap_entries,
            cap_bytes,
            given: Given { opens_room: 0, other_room: 0, own_call: 0, server: 0 },
            ids: 0,
            times: Times { oldest: 0, newest: 0 },
            keeps: 0,
        }
    }
}

/// The log's end, which [`inv`] keeps in range.
pub fn log_end(h: &Holder) -> (result: Position)
    requires
        inv(*h),
    ensures
        result.0 == end(*h),
{
    Position(h.base.0 + h.entries.len() as u64)
}

/// One mount of the file system, in one boot of the guest.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Mounted {
    /// A name no other boot of the guest has.
    pub boot: u64,
    /// A name no other mount has.
    pub mount: u64,
}

/// The number a worker says HELLO with. `kept` is the mount that last took a
/// number here and that number, `logged` the number of the log's latest entry.
/// The workers of one mount share a number. A new mount, of this boot or of a
/// later one, takes a higher one: it holds nothing of what the one before it
/// held, and the server makes what it applied durable before it takes it.
pub fn boot_number(kept: Option<(Mounted, Boot)>, now: Mounted, logged: Option<Boot>) -> (result:
    Boot)
    ensures
        kept matches Some((at, number)) ==> {
            &&& at == now ==> result == number
            &&& at != now && number.0 < u64::MAX ==> result.0 > number.0
        },
        logged matches Some(last) ==> (last.0 < u64::MAX && !(kept matches Some(k) && k.0 == now)
            ==> result.0 > last.0),
{
    let mut last: u64 = 0;
    if let Some((at, number)) = kept {
        if at.boot == now.boot && at.mount == now.mount {
            return number;
        }
        last = number.0;
    }
    let logged = match logged {
        Some(number) => number.0,
        None => 0,
    };
    if logged > last {
        last = logged;
    }
    Boot(last.saturating_add(1))
}

/// What the holder is told of SYNC's answer, in this order: the programs are
/// answered between them. `kept` is what the server keeps for each grant,
/// counted after it applied `applied`, and `upto` what it holds durably. Room
/// comes first: a call that waited for it is not to find the log durable and
/// its grant still short, and give the folder back.
pub fn synced_events(kept: &Vec<(GrantId, Disk)>, applied: Position, upto: Position) -> (result: Vec<
    Event,
>)
    ensures
        result@.len() == kept@.len() + 1,
        forall|k: int| 0 <= k < kept@.len() ==> #[trigger] result@[k] == (Event::Roomed {
            number: kept@[k].0,
            upto: applied,
            left: kept@[k].1,
        }),
        result@[kept@.len() as int] == (Event::Synced { upto }),
{
    let mut out: Vec<Event> = Vec::new();
    let mut i: usize = 0;
    while i < kept.len()
        invariant
            i <= kept.len(),
            out@.len() == i,
            forall|k: int| 0 <= k < i ==> #[trigger] out@[k] == (Event::Roomed {
                number: kept@[k].0,
                upto: applied,
                left: kept@[k].1,
            }),
        decreases kept.len() - i,
    {
        let (number, left) = kept[i];
        out.push(Event::Roomed { number, upto: applied, left });
        i += 1;
    }
    out.push(Event::Synced { upto });
    out
}

/// What the holder is told of a RENEW's answer, in this order: each step is
/// seen by the programs, which are answered between them. What is gone goes
/// first, and the lease runs longer only if nothing was.
pub fn renewal(recalled: &Vec<GrantId>, stale: &Vec<GrantId>, sent: Millis, generation: u64) -> (result:
    Vec<Event>)
    ensures
        forall|k: int| 0 <= k < stale@.len() ==> #[trigger] result@[k] == (Event::Stale {
            number: stale@[k],
        }),
        forall|k: int|
            0 <= k < recalled@.len() ==> result@[stale@.len() + k] == (Event::Recalled {
                number: #[trigger] recalled@[k],
            }),
        forall|k: int|
            0 <= k < result@.len() && (#[trigger] result@[k]) is Renewed ==> stale@.len() == 0 && k
                == result@.len() - 1,
        stale@.len() == 0 ==> result@.len() == recalled@.len() + 1 && result@[result@.len() - 1]
            == (Event::Renewed { sent, generation }),
        stale@.len() > 0 ==> result@.len() == stale@.len() + recalled@.len(),
{
    let mut out: Vec<Event> = Vec::new();
    let mut i: usize = 0;
    while i < stale.len()
        invariant
            i <= stale.len(),
            out@.len() == i,
            forall|k: int| 0 <= k < i ==> #[trigger] out@[k] == (Event::Stale { number: stale@[k] }),
        decreases stale.len() - i,
    {
        out.push(Event::Stale { number: stale[i] });
        i += 1;
    }
    let mut j: usize = 0;
    while j < recalled.len()
        invariant
            j <= recalled.len(),
            out@.len() == stale@.len() + j,
            forall|k: int|
                0 <= k < stale@.len() ==> #[trigger] out@[k] == (Event::Stale { number: stale@[k] }),
            forall|k: int|
                0 <= k < j ==> out@[stale@.len() + k] == (Event::Recalled {
                    number: #[trigger] recalled@[k],
                }),
            forall|k: int| 0 <= k < out@.len() ==> !((#[trigger] out@[k]) is Renewed),
        decreases recalled.len() - j,
    {
        out.push(Event::Recalled { number: recalled[j] });
        j += 1;
    }
    if stale.len() == 0 {
        out.push(Event::Renewed { sent, generation });
    }
    out
}

/// Some grant of `grants` has this number.
pub open spec fn has_grant(grants: Seq<Held>, number: GrantId) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == number
}

/// The server lists it and the holder does not have it.
pub open spec fn unheard_of(h: Holder, listed: Seq<GrantId>, number: GrantId) -> bool {
    listed.contains(number) && !has_grant(h.grants@, number)
}

/// The holder has it and the server does not list it.
pub open spec fn gone_there(h: Holder, listed: Seq<GrantId>, number: GrantId) -> bool {
    has_grant(h.grants@, number) && !listed.contains(number)
}

proof fn push_keeps<T>(s: Seq<T>, x: T)
    ensures
        forall|y: T| s.contains(y) ==> #[trigger] s.push(x).contains(y),
        s.push(x).contains(x),
{
    assert forall|y: T| s.contains(y) implies #[trigger] s.push(x).contains(y) by {
        let k = choose|k: int| 0 <= k < s.len() && s[k] == y;
        assert(s.push(x)[k] == y);
    }
    assert(s.push(x)[s.len() as int] == x);
}

fn among(numbers: &Vec<GrantId>, number: GrantId) -> (result: bool)
    ensures
        result == numbers@.contains(number),
{
    let mut i: usize = 0;
    while i < numbers.len()
        invariant
            i <= numbers.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] numbers@[k] != number,
        decreases numbers.len() - i,
    {
        if numbers[i].0 == number.0 {
            assert(numbers@[i as int] == number);
            return true;
        }
        i += 1;
    }
    false
}

/// What the holder is told of the answer to its HELLO, in this order. `listed`
/// is every grant the server has of this owner and `upto` what it has applied.
/// A server short of what it had made durable has lost it. Otherwise the
/// position comes first; then each grant the holder does not have, whose reply
/// was lost, is recalled; then each the server does not have is gone.
pub fn welcome(h: &Holder, listed: &Vec<GrantId>, upto: Position) -> (result: Vec<Event>)
    ensures
        upto.0 < h.base.0 ==> result@ == seq![Event::Failed],
        upto.0 >= h.base.0 ==> {
            &&& result@.len() >= 1
            &&& result@[0] == if h.rejoining {
                Event::Greeted { boot: h.boot, upto }
            } else {
                Event::Position { upto }
            }
            &&& forall|k: int|
                1 <= k < result@.len() ==> match #[trigger] result@[k] {
                    Event::Recalled { number } => unheard_of(*h, listed@, number),
                    Event::Stale { number } => gone_there(*h, listed@, number),
                    _ => false,
                }
            &&& forall|j: int, k: int|
                0 <= j < k < result@.len() && (#[trigger] result@[j]) is Stale ==> (
                #[trigger] result@[k]) is Stale
            &&& forall|i: int|
                0 <= i < listed@.len() && !has_grant(h.grants@, #[trigger] listed@[i])
                    ==> result@.contains(Event::Recalled { number: listed@[i] })
            &&& forall|i: int|
                0 <= i < h.grants@.len() && !listed@.contains((#[trigger] h.grants@[i]).number)
                    ==> result@.contains(Event::Stale { number: h.grants@[i].number })
        },
{
    let mut out: Vec<Event> = Vec::new();
    if rolled_back(upto, h.base) {
        out.push(Event::Failed);
        assert(out@ =~= seq![Event::Failed]);
        return out;
    }
    if h.rejoining {
        out.push(Event::Greeted { boot: h.boot, upto });
    } else {
        out.push(Event::Position { upto });
    }
    let ghost first = out@[0];
    let mut i: usize = 0;
    while i < listed.len()
        invariant
            i <= listed.len(),
            out@.len() >= 1,
            out@[0] == first,
            !(first is Stale),
            forall|k: int|
                1 <= k < out@.len() ==> match #[trigger] out@[k] {
                    Event::Recalled { number } => unheard_of(*h, listed@, number),
                    _ => false,
                },
            forall|k: int|
                0 <= k < i && !has_grant(h.grants@, #[trigger] listed@[k]) ==> out@.contains(
                    Event::Recalled { number: listed@[k] },
                ),
        decreases listed.len() - i,
    {
        let number = listed[i];
        if call::held(&h.grants, number).is_none() {
            assert(listed@.contains(listed@[i as int]));
            proof {
                push_keeps(out@, Event::Recalled { number });
            }
            out.push(Event::Recalled { number });
        }
        i += 1;
    }
    let ghost recalls = out@;
    let mut j: usize = 0;
    while j < h.grants.len()
        invariant
            j <= h.grants.len(),
            out@.len() >= recalls.len() >= 1,
            out@[0] == first,
            !(first is Stale),
            forall|k: int| 0 <= k < recalls.len() ==> #[trigger] out@[k] == recalls[k],
            forall|k: int|
                1 <= k < recalls.len() ==> match #[trigger] recalls[k] {
                    Event::Recalled { number } => unheard_of(*h, listed@, number),
                    _ => false,
                },
            forall|k: int|
                recalls.len() <= k < out@.len() ==> match #[trigger] out@[k] {
                    Event::Stale { number } => gone_there(*h, listed@, number),
                    _ => false,
                },
            forall|k: int|
                0 <= k < listed@.len() && !has_grant(h.grants@, #[trigger] listed@[k])
                    ==> out@.contains(Event::Recalled { number: listed@[k] }),
            forall|k: int|
                0 <= k < j && !listed@.contains((#[trigger] h.grants@[k]).number) ==> out@.contains(
                    Event::Stale { number: h.grants@[k].number },
                ),
        decreases h.grants.len() - j,
    {
        let number = h.grants[j].number;
        if !among(listed, number) {
            assert(h.grants@[j as int].number == number);
            proof {
                push_keeps(out@, Event::Stale { number });
            }
            out.push(Event::Stale { number });
        }
        j += 1;
    }
    assert forall|a: int, b: int|
        0 <= a < b < out@.len() && (#[trigger] out@[a]) is Stale implies (
    #[trigger] out@[b]) is Stale by {
        if a < recalls.len() {
            assert(out@[a] == recalls[a]);
        }
    }
    out
}

/// Whether the link must say HELLO again, on a new connection: the mount's NFS
/// session is not the one it said it with, or a call was refused because the
/// server does not know who sent it. A grant that is gone is refused STALE,
/// which is another thing.
pub fn hello_again(said: u128, now: u128, refused: Option<u32>) -> (result: bool)
    ensures
        result <==> said != now || (refused matches Some(status) && (status == STALE_CLIENTID
            || status == BADSESSION || status == DEADSESSION)),
{
    if said != now {
        return true;
    }
    match refused {
        Some(status) => status == STALE_CLIENTID || status == BADSESSION || status == DEADSESSION,
        None => false,
    }
}

/// Whether a file opened when [`Holder::losses`] said `since` is one a loss
/// took with it: every call through it fails, from the loss on.
pub fn gone(since: u64, losses: u64) -> (result: bool)
    ensures
        result == (since < losses),
{
    since < losses
}

/// Record a loss: calls on files open now fail from here on, and a request
/// waiting for changes the server does not hold never goes.
pub(super) fn lose(h: Holder) -> (result: Holder)
    requires
        inv(h),
        h.grants@.len() == 0,
    ensures
        inv(result),
        result == (Holder {
            lost: true,
            losses: result.losses,
            crossings: result.crossings,
            ..h
        }),
        moved(h.crossings@, result.crossings@, h.base.0, None, u64::MAX),
        result.losses >= h.losses,
        !h.lost && h.losses < u64::MAX ==> result.losses > h.losses,
        h.lost ==> result.losses == h.losses,
{
    let mut h = h;
    if !h.lost && h.losses < u64::MAX {
        h.losses += 1;
    }
    h.lost = true;
    h.crossings = remap(h.crossings, h.base.0, None, u64::MAX);
    h
}

/// Whether an fsync that saw the log end at `upto` may return.
pub fn saved(h: &Holder, upto: Position) -> (result: Saved)
    ensures
        result is Yes <==> upto.0 <= h.base.0 && upto.0 < u64::MAX,
        result is Lost <==> upto.0 == u64::MAX || (upto.0 > h.base.0 && h.lost),
{
    if upto.0 == u64::MAX {
        Saved::Lost
    } else if upto.0 <= h.base.0 {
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
            Event::Synced { upto } => result.0.base == upto && upto.0 > h.base.0,
            Event::Granted { upto, .. } => result.0.base == upto && upto.0 > h.base.0
                && h.entries@.len() == 0 && !h.rejoining,
            Event::Greeted { upto, .. } => result.0.base == upto && upto.0 > h.base.0,
            Event::Unknown | Event::Woke { .. } => h.entries@.len() == 0 && result.0.base.0 == 0,
            Event::Cleared => result.0.base.0 == 0,
            _ => false,
        },
        h.lost && !(event is Cleared || event is GuestRestarted) ==> result.0.lost,
        // A file that was gone stays gone, and every new loss takes the files
        // open at it.
        result.0.losses >= h.losses,
        !h.lost && result.0.lost && h.losses < u64::MAX ==> result.0.losses > h.losses,
        // A copy never keeps the original's id.
        event matches Event::Woke { copy } ==> (copy ==> result.1 is NewOwner),
        // A close frees one place of its grant, and nothing else does.
        event matches Event::Closed { number } ==> (result.0 == h || exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number
                && h.grants@[i].opens > 0 && result.0.grants@ == h.grants@.update(
                i,
                Held { opens: (h.grants@[i].opens - 1) as u64, ..h.grants@[i] },
            )),
        // A successor's count is that of the opens kept.
        event matches Event::Opens { held } ==> result.0.grants@.len() == h.grants@.len()
            && forall|i: int|
            0 <= i < h.grants@.len() ==> (#[trigger] result.0.grants@[i]).opens == held_under(
                held@,
                h.grants@[i].number,
            ),
        // A lock leaves the list only when its program lets it go, the server
        // has it, or everything goes.
        !(event is Adopted || event is GuestRestarted || event is Woke || event is Cleared)
            ==> result.0.locks@.len() >= h.locks@.len(),
        // What a request at the server names is held until it is done, or the
        // programs are gone.
        // Only the server's word makes room to keep a deleted file, and that
        // is its count less the changes logged past what it had applied.
        event matches Event::Granted { upto, keeps, .. } ==> result.0.keeps == h.keeps || (
        h.base.0 <= upto.0 && result.0.keeps as int == less_kept(keeps, h, upto)),
        result.0.keeps > h.keeps ==> event is Granted,
        // A grant's room is raised only to what the server says it keeps, less
        // what is logged past what that counts.
        event matches Event::Roomed { number, upto, left } ==> result.0.grants@.len()
            == h.grants@.len() && forall|i: int|
            0 <= i < h.grants@.len() ==> {
                let room = (#[trigger] result.0.grants@[i]).room;
                room == h.grants@[i].room || (h.grants@[i].number == number && h.base.0 <= upto.0
                    && room.blocks == less(
                    left.blocks as int,
                    capped(owed(past(h, upto), number).0) as int,
                ) && room.inodes == less(
                    left.inodes as int,
                    capped(owed(past(h, upto), number).1) as int,
                ))
            },
        // After a server restart no grant has disk room until the server says.
        event is Restarted ==> result.0.grants@.len()
            == h.grants@.len() && forall|i: int|
            0 <= i < h.grants@.len() ==> {
                let room = (#[trigger] result.0.grants@[i]).room;
                room.blocks == 0 && room.inodes == 0
            },
        !(event is Crossed || event is Ran || event is Unanswered || event is GuestRestarted)
            ==> same_crossings(
            h.crossings@,
            result.0.crossings@,
        ),
        // A new worker ends the requests that are over, and no other.
        event matches Event::Unanswered { held } ==> (forall|i: int|
            0 <= i < h.crossings@.len() && held@.contains((#[trigger] h.crossings@[i]).id)
                ==> result.0.crossings@.contains(h.crossings@[i])) && (forall|j: int|
            0 <= j < result.0.crossings@.len() ==> held@.contains(
                (#[trigger] result.0.crossings@[j]).id,
            ) && h.crossings@.contains(result.0.crossings@[j])),
        event matches Event::Crossed { id } ==> !has_crossing(result.0.crossings@, id),
        // One that has run keeps its record, which holds nothing back.
        event matches Event::Ran { id } ==> ran_one(h.crossings@, result.0.crossings@, id),
        // At a loss, one that still waited never goes.
        !h.lost && result.0.lost ==> moved(
            h.crossings@,
            result.0.crossings@,
            h.base.0,
            None,
            u64::MAX,
        ),
        // In a log that starts again, one that was covered stays covered.
        event is Cleared && h.lost ==> forall|i: int|
            0 <= i < h.crossings@.len() ==> (#[trigger] result.0.crossings@[i]).upto.0 == (
            if h.crossings@[i].upto.0 <= h.base.0 && h.crossings@[i].upto.0 < u64::MAX {
                0u64
            } else {
                u64::MAX
            }),
        // A grant is given back only once it is adopted and every name lent
        // under it has run out.
        event matches Event::GiveBack { number } ==> (result.1 is Release ==> exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number
                && h.grants@[i].adopted && unwaited(h.grants@[i]) && (h.grants@[i].recalled matches Some(
                at,
            ) && at.0 + h.lend.0 <= clock.now.0)),
        // Once said, a recalled grant waits for no write back.
        event matches Event::Drained { number } ==> (clock.generation == h.generation ==> forall|
            i: int,
        |
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && (forall|k: int|
                0 <= k < i ==> (#[trigger] h.grants@[k]).number != number) && h.grants@[i].recalled
                is Some ==> result.0.grants@[i].drained),
{
    // Unannounced: nothing is heard until the platform says which this is.
    let heard = clock.generation == h.generation || matches!(
        event,
        Event::Woke { .. } | Event::Written { .. } | Event::Wanted { .. } | Event::WorkerRestarted
            | Event::Closed { .. } | Event::Opens { .. }
            | Event::GuestRestarted { .. } | Event::Cleared | Event::Crossed { .. }
            | Event::Unanswered { .. } | Event::Ran { .. } | Event::Restarted
    );
    if !heard {
        return (h, Tell::Done);
    }
    match event {
        Event::Granted { number, node, upto, sent, generation, room, ids, times, keeps } => {
            if generation != h.generation || sent.0 < h.since.0 {
                (h, Tell::Done)
            } else {
                let h = counted(h, number, upto, keeps);
                (Holder { ids, times, ..granted(h, number, node, upto, sent, room) }, Tell::Done)
            }
        },
        Event::Renewed { sent, generation } => if generation == h.generation {
            (renewed(h, sent), Tell::Done)
        } else {
            (h, Tell::Done)
        },
        Event::Expired { at } => (expired(h, at), Tell::Done),
        Event::Recalled { number } => recall(h, number, Cause::Server, clock.now),
        Event::Yield { number } => recall(h, number, Cause::OwnCall, clock.now),
        Event::Closed { number } => (closed(h, number), Tell::Done),
        Event::Roomed { number, upto, left } => (roomed(h, number, upto, left), Tell::Done),
        Event::Restarted => (restarted(h), Tell::Done),
        Event::Opens { held } => (recounted(h, held), Tell::Done),
        Event::GiveBack { number } => give_back(h, number, clock.now),
        Event::Drained { number } => (drained(h, number), Tell::Done),
        Event::Adopted { number } => (adopted(h, number), Tell::Done),
        Event::Crossed { id } => (crossed(h, id), Tell::Done),
        Event::Ran { id } => (ran(h, id), Tell::Done),
        Event::Unanswered { held } => (unanswered(h, held), Tell::Done),
        Event::Position { upto } => {
            let mut h = h;
            if !h.lost && h.base.0 <= upto.0 && upto.0 <= h.written.0 {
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
        Event::Failed => (lose(refused(h)), Tell::Done),
        Event::Greeted { boot, upto } => (rejoined(h, boot, upto, clock.now), Tell::Done),
        Event::Unknown => life::unknown(h),
        Event::Written { upto } => {
            let end = log_end(&h);
            let mut h = h;
            if h.written.0 < upto.0 && upto.0 <= end.0 {
                h.written = upto;
            }
            (h, Tell::Done)
        },
        Event::Wanted { upto } => (call::wants(h, upto), Tell::Done),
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
