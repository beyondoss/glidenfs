//! The holder's side: what may be answered without the server, the log of
//! changes not yet sent, and what happens to them.
//!
//! One value per owner, for all its grants: there is one log, so a change
//! made later never arrives first, whichever folder it was made in.
//!
//! The caller's contract:
//! * `seen`, `grants`, `base` and the entries up to `journaled` survive a
//!   crash of the holder; the caller says [`Event::Journaled`] only after they
//!   are on its disk;
//! * it keeps `locks` with the log: a lock is on its disk before the program
//!   is told it holds it;
//! * on [`Due::Establish`] it takes the lock at the server, then says
//!   [`Event::Established`]; on [`Due::Confirm`] it renews the grant and says
//!   [`Event::Confirmed`] when that renewal is accepted;
//! * it names every lock it takes with an `id` it has not used before;
//! * it drops its cache of a node with the grant that covered it;
//! * [`Clock::now`] advances while the holder runs, and [`Clock::generation`]
//!   changes whenever the holder may have been stopped, restored or copied
//!   without being told, before any program runs again;
//! * the names given for a file are distinct names it really has;
//! * it sends what [`due`] lists until it is answered.
//!
//! What Verus holds it to, with no bound on the history:
//! * the log is `base` durable changes followed by the entries, with no hole;
//! * `base` moves only when the server says a position is durable, so an
//!   fsync reported done is durable;
//! * an entry is sent only after it is journaled and only at `applied + 1`;
//! * a file is answered alone only if every one of its names is under a live,
//!   unexpired grant of this generation;
//! * lost changes are never reported as saved, and a lost holder stays lost;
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
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{LEASE_MS, Node, is_covered};

verus! {

/// One grant as the holder knows it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Held {
    pub number: u64,
    pub node: Node,
    /// The server is taking it back: nothing more is answered under it.
    pub returning: bool,
    /// Answer alone only before then.
    pub deadline: u64,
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
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct Holder {
    /// The highest grant number ever heard: nothing at or below it is new.
    pub seen: u64,
    pub grants: Vec<Held>,
    /// Changes the server holds durably.
    pub base: u64,
    /// Changes the server is believed to have applied.
    pub applied: u64,
    /// Changes on the holder's own disk.
    pub journaled: u64,
    /// Changes `base + 1 ..`, in the order they were made.
    pub entries: Vec<Entry>,
    /// Locks taken here that only the grant still protects.
    pub locks: Vec<Lock>,
    /// Changes or locks were refused. Final: every later call fails.
    pub lost: bool,
    /// The last generation seen.
    pub generation: u64,
    /// Writers wait at this many entries.
    pub cap_entries: u64,
    /// And at this many bytes.
    pub cap_bytes: u64,
}

/// What the holder reads of time, with every event.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Clock {
    pub now: u64,
    /// Changed by the platform at every resume and in every copy.
    pub generation: u64,
}

/// What a program asks for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Kind {
    Read,
    /// A change inside the holder's grants, this large.
    Change { bytes: u64 },
    /// A byte-range or whole-file lock, named by the holder.
    Lock { id: u64 },
    /// A change that reaches outside the grants: a rename or link across
    /// their edge.
    Outside,
}

/// What to do with it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Answer {
    /// Answered here.
    Local,
    /// Not yet: ask again.
    Wait,
    /// Send it to the server, as plain NFS does.
    Server,
    /// An error to the program.
    Error,
    Done,
    /// Tell the server the grant is given back.
    Release { number: u64 },
    /// The server has, or may have, the lock the program let go: unlock it
    /// there.
    Unlock { id: u64 },
}

/// What happened.
#[derive(Debug)]
pub enum Event {
    /// The server's grant, answering a request sent at `sent` in
    /// `generation`.
    Granted { number: u64, node: Node, sent: u64, generation: u64 },
    /// A renewal sent at `sent` in `generation` was accepted.
    Renewed { number: u64, sent: u64, generation: u64 },
    /// A program's call on the object with these names (after the change, for
    /// a change), which the file system says has `links` of them. A folder
    /// has one.
    Call { names: Vec<Node>, links: u64, kind: Kind },
    Recall { number: u64 },
    /// Give back a recalled grant that has nothing left to send.
    GiveBack { number: u64 },
    /// The server has applied this many changes.
    Position { upto: u64 },
    /// The server holds this many durably.
    Synced { upto: u64 },
    Stale { number: u64 },
    /// A program lets a lock go.
    Unlock { id: u64 },
    /// The server now holds this lock.
    Established { id: u64 },
    /// A renewal asked for after [`Event::Established`] was accepted.
    Confirmed { id: u64 },
    /// The log is on the holder's disk up to this position.
    Journaled { upto: u64 },
    /// The holder crashed and came back from its disk.
    Restarted,
}

/// Whether an fsync of everything up to a position may return.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Saved {
    Yes,
    NotYet,
    Lost,
}

/// Something to send, or to write to the holder's disk.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Due {
    Journal { upto: u64 },
    Entry { number: u64, seq: u64 },
    Sync { number: u64 },
    /// Take this lock at the server, so that its grant can be given back.
    Establish { id: u64 },
    /// Renew `number` to learn that the taken lock was never unprotected.
    Confirm { id: u64, number: u64 },
    GiveBack { number: u64 },
    Renew { number: u64 },
}

/// What the grants say about one object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Claim {
    /// Every name is under a fresh grant; the change is logged under this one.
    Alone { number: u64 },
    /// Every name is under a grant, but one is being taken back or has lapsed.
    Busy,
    /// Some name is not held.
    Elsewhere,
}

/// The log's end.
pub open spec fn end(h: Holder) -> int {
    h.base + h.entries@.len()
}

pub open spec fn inv(h: Holder) -> bool {
    &&& h.base <= h.applied <= end(h)
    &&& h.base <= h.journaled <= end(h)
    &&& end(h) <= u64::MAX
}

/// Some local lock keeps the grant `number` from being given back.
pub open spec fn binds(locks: Seq<Lock>, number: u64) -> bool {
    exists|i: int|
        0 <= i < locks.len() && ((#[trigger] locks[i]).number == number || locks[i].linked)
}

/// A grant under which `node` may be answered alone at `now`.
pub open spec fn answers(grants: Seq<Held>, node: Seq<u64>, now: u64) -> bool {
    exists|i: int|
        0 <= i < grants.len() && super::covers((#[trigger] grants[i]).node@, node) && !grants[i].returning
            && now < grants[i].deadline
}

impl Holder {
    /// An owner that holds nothing, with its cap.
    pub fn new(cap_entries: u64, cap_bytes: u64) -> (result: Holder)
        ensures
            inv(result),
            !result.lost,
    {
        Holder {
            seen: 0,
            grants: Vec::new(),
            base: 0,
            applied: 0,
            journaled: 0,
            entries: Vec::new(),
            locks: Vec::new(),
            lost: false,
            generation: 0,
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

fn covering(grants: &Vec<Held>, node: &Node) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len() && super::covers(grants@[i as int].node@, node@),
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

fn held(grants: &Vec<Held>, number: u64) -> (found: Option<usize>)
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

fn claim(grants: &Vec<Held>, names: &Vec<Node>, links: u64, now: u64) -> (result: Claim)
    ensures
        result is Alone ==> names@.len() > 0 && names@.len() >= links && forall|k: int|
            0 <= k < names@.len() ==> answers(grants@, (#[trigger] names@[k])@, now),
{
    if names.len() == 0 || (names.len() as u64) < links {
        return Claim::Elsewhere;
    }
    let mut number: u64 = 0;
    let mut busy = false;
    let mut k: usize = 0;
    while k < names.len()
        invariant
            k <= names.len(),
            !busy ==> forall|j: int|
                0 <= j < k ==> answers(grants@, (#[trigger] names@[j])@, now),
        decreases names.len() - k,
    {
        let Some(i) = covering(grants, &names[k]) else {
            return Claim::Elsewhere;
        };
        if grants[i].returning || now >= grants[i].deadline {
            busy = true;
        } else {
            assert(answers(grants@, names@[k as int]@, now));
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

/// Whether any change in the log was made under `number`, or to a file that
/// may also be named under it.
fn unsent(entries: &Vec<Entry>, number: u64) -> (result: bool)
    ensures
        !result ==> forall|i: int|
            0 <= i < entries@.len() ==> (#[trigger] entries@[i]).number != number
                && !entries@[i].linked,
{
    let mut i: usize = 0;
    while i < entries.len()
        invariant
            i <= entries.len(),
            forall|j: int|
                0 <= j < i ==> (#[trigger] entries@[j]).number != number && !entries@[j].linked,
        decreases entries.len() - i,
    {
        if entries[i].number == number || entries[i].linked {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether a lock that is still local was taken under `number`, or on a file
/// that may also be named under it.
fn locked(locks: &Vec<Lock>, number: u64) -> (result: bool)
    ensures
        result == binds(locks@, number),
{
    let mut i: usize = 0;
    while i < locks.len()
        invariant
            i <= locks.len(),
            forall|j: int|
                0 <= j < i ==> (#[trigger] locks@[j]).number != number && !locks@[j].linked,
        decreases locks.len() - i,
    {
        if locks[i].number == number || locks[i].linked {
            return true;
        }
        i += 1;
    }
    false
}

/// Where the lock named `id` is.
fn lock_at(locks: &Vec<Lock>, id: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < locks@.len() && locks@[i as int].id == id,
{
    let mut i: usize = 0;
    while i < locks.len()
        decreases locks.len() - i,
    {
        if locks[i].id == id {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether the log has no room for `bytes` more. An empty log takes anything.
fn full(h: &Holder, bytes: u64) -> bool {
    if h.entries.len() == 0 {
        return false;
    }
    let mut total: u64 = bytes;
    let mut i: usize = 0;
    while i < h.entries.len()
        decreases h.entries.len() - i,
    {
        total = total.saturating_add(h.entries[i].bytes);
        i += 1;
    }
    h.entries.len() as u64 >= h.cap_entries || total > h.cap_bytes
}

/// Through the server, but never ahead of the log.
fn after_log(h: &Holder) -> (result: Answer)
    ensures
        result is Server <==> h.entries@.len() == 0,
        result is Server || result is Wait,
{
    if h.entries.len() == 0 {
        Answer::Server
    } else {
        Answer::Wait
    }
}

struct Call {
    names: Vec<Node>,
    links: u64,
    kind: Kind,
}

fn call(h: Holder, asked: Call, now: u64) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        !(asked.kind is Lock && result.1 is Local) ==> result.0.locks == h.locks,
        asked.kind is Lock && result.1 is Local ==> result.0.locks@.len() == h.locks@.len() + 1
            && result.0.entries == h.entries,
        h.lost ==> result.1 is Error,
        result.1 is Local ==> asked.names@.len() > 0 && !h.lost && !(asked.kind is Outside) && asked.names@.len()
            >= asked.links && forall|k: int|
            0 <= k < asked.names@.len() ==> answers(
                h.grants@,
                (#[trigger] asked.names@[k])@,
                now,
            ),
        !((asked.kind is Change || asked.kind is Lock) && result.1 is Local) ==> result.0 == h,
        asked.kind is Change && result.1 is Local ==> result.0.entries@.len() == h.entries@.len() + 1
            && result.0.entries@.subrange(0, h.entries@.len() as int) == h.entries@,
        // Nothing that changes state overtakes the log.
        !(asked.kind is Read) && result.1 is Server ==> h.entries@.len() == 0,
{
    if h.lost {
        return (h, Answer::Error);
    }
    if matches!(asked.kind, Kind::Outside) {
        let answer = after_log(&h);
        return (h, answer);
    }
    let number = match claim(&h.grants, &asked.names, asked.links, now) {
        Claim::Alone { number } => number,
        Claim::Busy => return (h, Answer::Wait),
        Claim::Elsewhere => {
            // A file with one name that is not held has nothing in the log.
            let read = matches!(asked.kind, Kind::Read) && asked.links <= 1;
            let answer = if read { Answer::Server } else { after_log(&h) };
            return (h, answer);
        },
    };
    let bytes = match asked.kind {
        Kind::Change { bytes } => bytes,
        Kind::Lock { id } => {
            let mut h = h;
            h.locks.push(Lock { id, number, linked: asked.links > 1, taken: false });
            return (h, Answer::Local);
        },
        _ => return (h, Answer::Local),
    };
    if full(&h, bytes) || log_end(&h) == u64::MAX {
        return (h, Answer::Wait);
    }
    let ghost before = h.entries@;
    let mut h = h;
    h.entries.push(Entry { number, bytes, linked: asked.links > 1 });
    assert(h.entries@.subrange(0, before.len() as int) =~= before);
    (h, Answer::Local)
}

/// No grant answers anything until it is renewed.
fn lapse(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.applied == h.applied,
        result.journaled == h.journaled,
        result.entries == h.entries,
        result.locks == h.locks,
        result.lost == h.lost,
        result.generation == h.generation,
        forall|node: Seq<u64>, now: u64| !answers(result.grants@, node, now),
{
    let mut h = h;
    let ghost before = h;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            h.base == before.base,
            h.applied == before.applied,
            h.journaled == before.journaled,
            h.entries == before.entries,
            h.locks == before.locks,
            h.lost == before.lost,
            h.generation == before.generation,
            forall|k: int| 0 <= k < i ==> (#[trigger] h.grants@[k]).deadline == 0,
        decreases h.grants.len() - i,
    {
        let mut grant = h.grants.remove(i);
        grant.deadline = 0;
        h.grants.insert(i, grant);
        i += 1;
    }
    h
}

/// Keep nothing that lets this holder answer alone. Unsent changes and local
/// locks are lost, and the holder says so from then on: a program must not
/// keep writing under a lock someone else may now be given.
fn refused(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.grants@.len() == 0,
        result.locks == h.locks,
        result.lost == (h.lost || h.entries@.len() > 0 || h.locks@.len() > 0),
{
    let mut h = h;
    if h.entries.len() > 0 || h.locks.len() > 0 {
        h.lost = true;
    }
    h.grants = Vec::new();
    h
}

/// The server holds `upto` changes durably, and has applied no more.
fn synced(h: Holder, upto: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.lost == h.lost,
        result.grants == h.grants,
        result.locks == h.locks,
        result.base == if h.base <= upto <= end(h) { upto as int } else { h.base as int },
        h.base <= upto <= end(h) ==> result.entries@ == h.entries@.subrange(
            upto - h.base,
            h.entries@.len() as int,
        ),
{
    let mut h = h;
    let end = log_end(&h);
    if upto < h.base {
        // Older than what is known: send again from `base`, which is safe.
        h.applied = h.base;
        return h;
    }
    if upto > end {
        return h;
    }
    let ghost before = h;
    while h.base < upto
        invariant
            before.base <= h.base <= upto <= end,
            end == before.base + before.entries@.len(),
            h.base + h.entries@.len() == end,
            h.entries@ == before.entries@.subrange(
                h.base - before.base,
                before.entries@.len() as int,
            ),
            h.lost == before.lost,
            h.locks == before.locks,
            h.grants == before.grants,
            h.journaled == before.journaled,
        decreases upto - h.base,
    {
        let _durable = h.entries.remove(0);
        h.base += 1;
        assert(h.entries@ =~= before.entries@.subrange(
            h.base - before.base,
            before.entries@.len() as int,
        ));
    }
    h.applied = upto;
    if h.journaled < upto {
        h.journaled = upto;
    }
    h
}

/// Hold a new grant; `deadline` is 0 if it was asked for before a resume.
fn granted(h: Holder, number: u64, node: Node, deadline: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.lost == h.lost,
        number <= h.seen ==> result == h,
        result.seen >= h.seen,
{
    if number <= h.seen {
        return h;
    }
    let mut h = h;
    h.seen = number;
    if !h.lost {
        h.grants.push(Held { number, node, returning: false, deadline });
    }
    h
}

fn renewed(h: Holder, number: u64, deadline: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.lost == h.lost,
{
    let mut h = h;
    if let Some(i) = held(&h.grants, number) {
        let mut grant = h.grants.remove(i);
        if grant.deadline < deadline {
            grant.deadline = deadline;
        }
        h.grants.insert(i, grant);
    }
    h
}

/// A number the holder does not have is given back at once, and remembered so
/// that its late grant is ignored.
fn recall(h: Holder, number: u64) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.lost == h.lost,
        !(result.1 is Local),
{
    let mut h = h;
    match held(&h.grants, number) {
        Some(i) => {
            let mut grant = h.grants.remove(i);
            grant.returning = true;
            h.grants.insert(i, grant);
            (h, Answer::Done)
        },
        None => {
            if h.seen < number {
                h.seen = number;
            }
            (h, Answer::Release { number })
        },
    }
}

fn give_back(h: Holder, number: u64) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.lost == h.lost,
        !(result.1 is Local),
        result.1 is Release ==> !binds(h.locks@, number) && forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked,
{
    let Some(i) = held(&h.grants, number) else {
        return (h, Answer::Done);
    };
    if !h.grants[i].returning || unsent(&h.entries, number) || locked(&h.locks, number) {
        return (h, Answer::Done);
    }
    let mut h = h;
    let _given = h.grants.remove(i);
    (h, Answer::Release { number })
}

/// The log after a crash: what was on disk, and no lease.
#[allow(clippy::cast_possible_truncation)] // At most the log's length.
fn restarted(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.lost == h.lost,
        result.locks == h.locks,
        end(result) == h.journaled,
        result.entries@ == h.entries@.subrange(0, h.journaled - h.base),
        forall|node: Seq<u64>, now: u64| !answers(result.grants@, node, now),
{
    let ghost before = h.entries@;
    let mut h = lapse(h);
    let keep = (h.journaled - h.base) as usize;
    h.entries.truncate(keep);
    h.applied = h.base;
    assert(h.entries@ =~= before.subrange(0, keep as int));
    h
}

/// The server has taken a listed lock. One no longer listed was let go
/// meanwhile.
fn established(h: Holder, id: u64) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        result.0.entries == h.entries,
        result.0.locks@.len() == h.locks@.len(),
        !(result.1 is Local),
{
    match lock_at(&h.locks, id) {
        Some(i) => {
            let mut h = h;
            let lock = h.locks[i];
            h.locks.set(i, Lock { taken: true, ..lock });
            (h, Answer::Done)
        },
        None => (h, Answer::Unlock { id }),
    }
}

/// The grant of a taken lock was live after the server took it: the server's
/// lock table protects it from here on.
fn confirmed(h: Holder, id: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.lost == h.lost,
        result.grants == h.grants,
        result.entries == h.entries,
{
    let found = lock_at(&h.locks, id);
    let mut h = h;
    let Some(i) = found else {
        return h;
    };
    if !h.lost && h.locks[i].taken {
        let _gone = h.locks.remove(i);
    }
    h
}

/// Let go of a listed lock. One that is not listed is at the server.
fn unlocked(h: Holder, id: u64) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.0.base == h.base,
        result.0.lost == h.lost,
        result.0.grants == h.grants,
        result.0.entries == h.entries,
        result.1 is Done || result.1 is Server || result.1 is Unlock,
        result.1 is Server ==> result.0 == h,
        !(result.1 is Server) ==> result.0.locks@.len() + 1 == h.locks@.len(),
{
    match lock_at(&h.locks, id) {
        Some(i) => {
            let mut h = h;
            let gone = h.locks.remove(i);
            let answer = if gone.taken { Answer::Unlock { id } } else { Answer::Done };
            (h, answer)
        },
        None => (h, Answer::Server),
    }
}

fn deadline(sent: u64, asked_in: u64, now_in: u64) -> u64 {
    if asked_in == now_in {
        sent.saturating_add(LEASE_MS)
    } else {
        0
    }
}

/// A new generation: nothing is answered alone before a renewal.
fn observe(h: Holder, generation: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.lost == h.lost,
        result.generation == generation,
        h.generation == generation ==> result == h,
        h.generation != generation ==> forall|node: Seq<u64>, now: u64|
            !answers(result.grants@, node, now),
{
    if h.generation == generation {
        return h;
    }
    let mut h = lapse(h);
    h.generation = generation;
    h
}

/// Decide one event.
pub fn step(h: Holder, event: Event, clock: Clock) -> (result: (Holder, Answer))
    requires
        inv(h),
    ensures
        inv(result.0),
        // Only the server's word moves the durable position.
        result.0.base != h.base ==> (event matches Event::Synced { upto } && result.0.base == upto
            && upto > h.base),
        h.lost ==> result.0.lost && result.0.base == h.base,
        // A lock leaves the list only when its program or the server says so.
        !(event is Unlock || event is Confirmed) ==> result.0.locks@.len() >= h.locks@.len(),
        result.1 is Local ==> (event matches Event::Call { names, links, .. } && !h.lost
            && h.generation == clock.generation && names@.len() >= links && forall|k: int|
            0 <= k < names@.len() ==> answers(h.grants@, (#[trigger] names@[k])@, clock.now)),
{
    let h = observe(h, clock.generation);
    match event {
        Event::Call { names, links, kind } => {
            let result = call(h, Call { names, links, kind }, clock.now);
            // In a new generation nothing answers, so nothing was answered.
            assert(result.1 is Local ==> answers(h.grants@, names@[0]@, clock.now));
            result
        },
        Event::Granted { number, node, sent, generation } => {
            let until = deadline(sent, generation, h.generation);
            (granted(h, number, node, until), Answer::Done)
        },
        Event::Renewed { number, sent, generation } => {
            let until = deadline(sent, generation, h.generation);
            (renewed(h, number, until), Answer::Done)
        },
        Event::Recall { number } => recall(h, number),
        Event::GiveBack { number } => give_back(h, number),
        Event::Position { upto } => {
            let end = log_end(&h);
            let mut h = h;
            if !h.lost && h.base <= upto && upto <= end {
                h.applied = upto;
            }
            (h, Answer::Done)
        },
        Event::Synced { upto } => if h.lost {
            (h, Answer::Done)
        } else {
            (synced(h, upto), Answer::Done)
        },
        Event::Stale { number } => if held(&h.grants, number).is_some() {
            (refused(h), Answer::Done)
        } else {
            (h, Answer::Done)
        },
        Event::Unlock { id } => if h.lost {
            (h, Answer::Error)
        } else {
            unlocked(h, id)
        },
        Event::Established { id } => established(h, id),
        Event::Confirmed { id } => (confirmed(h, id), Answer::Done),
        Event::Journaled { upto } => {
            let end = log_end(&h);
            let mut h = h;
            if h.journaled < upto && upto <= end {
                h.journaled = upto;
            }
            (h, Answer::Done)
        },
        Event::Restarted => (restarted(h), Answer::Done),
    }
}

#[allow(clippy::cast_possible_truncation)] // Verus proves it indexes the log.
/// Everything the holder owes the server and its own disk. Sent again until
/// answered, so a lost message needs no record.
pub fn due(h: &Holder) -> (result: Vec<Due>)
    requires
        inv(*h),
    ensures
        h.lost ==> result@.len() == 0,
        forall|i: int|
            0 <= i < result@.len() ==> (#[trigger] result@[i] matches Due::Entry { seq, .. } ==> seq
                == h.applied + 1 && seq <= h.journaled),
{
    let mut due = Vec::new();
    if h.lost {
        return due;
    }
    let end = log_end(h);
    if h.journaled < end {
        due.push(Due::Journal { upto: end });
    }
    if h.applied < h.journaled {
        let at = (h.applied - h.base) as usize;
        due.push(Due::Entry { number: h.entries[at].number, seq: h.applied + 1 });
    }
    let mut k: usize = 0;
    while k < h.locks.len()
        invariant
            k <= h.locks.len(),
            forall|j: int|
                0 <= j < due@.len() ==> (#[trigger] due@[j] matches Due::Entry { seq, .. } ==> seq
                    == h.applied + 1 && seq <= h.journaled),
        decreases h.locks.len() - k,
    {
        let lock = h.locks[k];
        if lock.taken {
            due.push(Due::Confirm { id: lock.id, number: lock.number });
        }
        k += 1;
    }
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            forall|k: int|
                0 <= k < due@.len() ==> (#[trigger] due@[k] matches Due::Entry { seq, .. } ==> seq
                    == h.applied + 1 && seq <= h.journaled),
        decreases h.grants.len() - i,
    {
        let grant = &h.grants[i];
        due.push(Due::Renew { number: grant.number });
        if h.applied > h.base {
            due.push(Due::Sync { number: grant.number });
        }
        if grant.returning && !unsent(&h.entries, grant.number) {
            let mut k: usize = 0;
            while k < h.locks.len()
                invariant
                    k <= h.locks.len(),
                    forall|j: int|
                        0 <= j < due@.len() ==> (#[trigger] due@[j] matches Due::Entry { seq, .. }
                            ==> seq == h.applied + 1 && seq <= h.journaled),
                decreases h.locks.len() - k,
            {
                if !h.locks[k].taken && (h.locks[k].number == grant.number || h.locks[k].linked) {
                    due.push(Due::Establish { id: h.locks[k].id });
                }
                k += 1;
            }
            if !locked(&h.locks, grant.number) {
                due.push(Due::GiveBack { number: grant.number });
            }
        }
        i += 1;
    }
    due
}

}
