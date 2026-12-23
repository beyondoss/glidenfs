//! The server's side: grants, take back, lease end and the position of each
//! holder's log.
//!
//! The caller's contract:
//! * `grants`, `last`, `floor` and each log's `durable` are on disk before the reply
//!   of the step that changed them is sent;
//! * when [`Out::sync`] is set, the volume is synced before that;
//! * a [`Reply::Apply`] change is applied before the next step, and applying
//!   and recording its position are one atomic step or are idempotent;
//! * it keeps sending a recall for every number in [`Server::recalled`];
//! * it says [`Event::Gone`] for a client that disconnects.
//!
//! What Verus holds it to, with no bound on the history:
//! * no two grants overlap, so no node ever has two owners;
//! * nothing is kept about an owner that holds nothing: a recalled number is a
//!   live grant's and a log is a grant holder's (a waiter goes when it is
//!   served, gone or has stopped asking);
//! * a log's positions never go back, though its row is dropped;
//! * every number is given once, restarts included;
//! * a change, sync or renewal under a number that is not live for its sender
//!   does nothing and is answered [`Reply::Stale`];
//! * a holder's changes are applied one position at a time, never past a gap;
//! * a [`Reply::Synced`] position is durable.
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

use super::{COOL_MS, LEASE_MS, Node, is_covered, overlaps};

mod log;
mod tidy;

use log::{change, release, renew, restart, sync};
use tidy::settle;

verus! {

/// The most grants one export has. Every access walks them all
/// (`tests/ownership_rows.rs` prints what that costs at this many).
pub const MAX_GRANTS: usize = 1024;

/// One owner's right to a node. Never changed: only made and dropped.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Grant {
    /// Given once; only rises.
    pub number: u64,
    /// The holder incarnation, as the transport authenticates it.
    pub owner: u64,
    /// Everything at and below it is covered.
    pub node: Node,
}

/// How far one holder's log has arrived.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Log {
    pub owner: u64,
    /// Changes applied, a prefix of the holder's log.
    pub applied: u64,
    /// Changes that survive a crash of the server.
    pub durable: u64,
    /// The owner's lease ends then.
    pub deadline: u64,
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
    /// `durable` is durable; the rest is lost at a restart.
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
        owner: u64,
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
        who: u64,
        touched: Vec<Node>,
        /// The request moves or removes what it touches.
        moves: bool,
    },
    /// Change number `seq` of `owner`'s log, made under grant `number`.
    Change { owner: u64, number: u64, seq: u64 },
    /// The holder wants what was applied to be durable.
    Sync { owner: u64, number: u64 },
    /// The holder gives a grant back; all its changes are durable.
    Release { owner: u64, number: u64 },
    Renew { owner: u64, number: u64 },
    /// The platform: the holder is about to sleep, be copied or snapshotted.
    WillSleep { owner: u64 },
    Woke { owner: u64 },
    /// The platform: the holder is stopped and will not run again, or the
    /// bound on waiting for it before a pause ran out.
    Stopped { owner: u64 },
    /// A client that was waiting has gone.
    Gone { who: u64 },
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
    /// Apply the change, at this position.
    Apply { upto: u64 },
    /// The change is not applied now; this many are.
    Position { upto: u64 },
    Synced { upto: u64 },
    Released { number: u64 },
    Renewed { number: u64 },
    Stale { number: u64 },
    Done,
}

/// The reply, and whether the volume must be synced before the new state is
/// recorded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Out {
    pub reply: Reply,
    pub sync: bool,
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

pub open spec fn inv(s: Server) -> bool {
    &&& tidy(s)
    &&& disjoint(s.grants@)
    &&& numbered(s.grants@, s.last)
    &&& forall|i: int| 0 <= i < s.logs@.len() ==> (#[trigger] s.logs@[i]).durable <= s.logs@[i].applied
}

pub open spec fn live(s: Server, owner: u64, number: u64) -> bool {
    exists|i: int|
        0 <= i < s.grants@.len() && (#[trigger] s.grants@[i]).owner == owner && s.grants@[i].number
            == number
}

/// Whether `grant` stands in the way of `who` reading, changing or moving
/// `node`.
pub open spec fn in_the_way(grant: Grant, who: u64, node: Seq<u64>, moves: bool) -> bool {
    (grant.owner != who && super::covers(grant.node@, node)) || (moves && super::covers(node, grant.node@))
}

/// Removing a grant leaves the rest disjoint.
proof fn removal(grants: Seq<Grant>, i: int)
    requires
        0 <= i < grants.len(),
        disjoint(grants),
    ensures
        disjoint(grants.remove(i)),
        forall|last: u64| numbered(grants, last) ==> #[trigger] numbered(grants.remove(i), last),
        kept(grants.remove(i), grants),
{
    let rest = grants.remove(i);
    assert forall|k: int| 0 <= k < rest.len() implies grants.contains(#[trigger] rest[k]) by {
        if k < i {
            assert(rest[k] == grants[k]);
        } else {
            assert(rest[k] == grants[k + 1]);
        }
    }
    assert forall|a: int, b: int| 0 <= a < b < rest.len() implies !super::overlapping(
        (#[trigger] rest[a]).node@,
        (#[trigger] rest[b]).node@,
    ) && rest[a].number != rest[b].number by {
        let x = if a < i { a } else { a + 1 };
        let y = if b < i { b } else { b + 1 };
        assert(rest[a] == grants[x]);
        assert(rest[b] == grants[y]);
    }
    assert forall|last: u64| numbered(grants, last) implies #[trigger] numbered(rest, last) by {
        assert forall|k: int| 0 <= k < rest.len() implies (#[trigger] rest[k]).number <= last by {
            let x = if k < i { k } else { k + 1 };
            assert(rest[k] == grants[x]);
        }
    }
}

/// A new grant takes no row's grant away.
proof fn pushed(grants: Seq<Grant>, made: Grant)
    ensures
        forall|n: u64| numbers(grants, n) ==> #[trigger] numbers(grants.push(made), n),
        forall|o: u64| has_owner(grants, o) ==> #[trigger] has_owner(grants.push(made), o),
{
    let more = grants.push(made);
    assert forall|n: u64| numbers(grants, n) implies #[trigger] numbers(more, n) by {
        let i = choose|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == n;
        assert(more[i] == grants[i]);
    }
    assert forall|o: u64| has_owner(grants, o) implies #[trigger] has_owner(more, o) by {
        let i = choose|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).owner == o;
        assert(more[i] == grants[i]);
    }
}

/// Drop every grant of `owner`.
fn end_owner(grants: Vec<Grant>, owner: u64) -> (rest: Vec<Grant>)
    requires
        disjoint(grants@),
    ensures
        disjoint(rest@),
        forall|last: u64| numbered(grants@, last) ==> #[trigger] numbered(rest@, last),
        kept(rest@, grants@),
        forall|i: int| 0 <= i < rest@.len() ==> (#[trigger] rest@[i]).owner != owner,
{
    let ghost before = grants@;
    let mut rest = grants;
    let mut i: usize = 0;
    while i < rest.len()
        invariant
            i <= rest.len(),
            disjoint(rest@),
            forall|last: u64| numbered(before, last) ==> #[trigger] numbered(rest@, last),
            kept(rest@, before),
            forall|k: int| 0 <= k < i ==> (#[trigger] rest@[k]).owner != owner,
        decreases rest.len() - i,
    {
        if rest[i].owner == owner {
            let ghost old_rest = rest@;
            proof {
                removal(old_rest, i as int);
            }
            let _dropped = rest.remove(i);
            assert(kept(rest@, before)) by {
                assert forall|k: int| 0 <= k < rest@.len() implies before.contains(
                    #[trigger] rest@[k],
                ) by {
                    assert(old_rest.contains(rest@[k]));
                }
            }
            assert forall|k: int| 0 <= k < i implies (#[trigger] rest@[k]).owner != owner by {
                assert(rest@[k] == old_rest[k]);
            }
        } else {
            i += 1;
        }
    }
    rest
}

fn listed(list: &Vec<u64>, value: u64) -> (result: bool)
    ensures
        result == list@.contains(value),
{
    let mut i: usize = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] list@[k] != value,
        decreases list.len() - i,
    {
        if list[i] == value {
            return true;
        }
        i += 1;
    }
    false
}

fn with(list: Vec<u64>, value: u64) -> (result: Vec<u64>)
    ensures
        forall|k: int|
            0 <= k < result@.len() ==> list@.contains(#[trigger] result@[k]) || result@[k] == value,
{
    let ghost before = list@;
    let mut list = list;
    assert forall|k: int| 0 <= k < list@.len() implies before.contains(#[trigger] list@[k]) by {
        assert(before[k] == list@[k]);
    }
    if !listed(&list, value) {
        list.push(value);
    }
    list
}

fn without(list: Vec<u64>, value: u64) -> Vec<u64> {
    let mut list = list;
    let mut i: usize = 0;
    while i < list.len()
        invariant
            i <= list.len(),
        decreases list.len() - i,
    {
        if list[i] == value {
            let _dropped = list.remove(i);
        } else {
            i += 1;
        }
    }
    list
}

fn find_grant(grants: &Vec<Grant>, owner: u64, number: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len() && grants@[i as int].owner == owner
            && grants@[i as int].number == number,
        found is None ==> forall|i: int|
            0 <= i < grants@.len() ==> !((#[trigger] grants@[i]).owner == owner
                && grants@[i].number == number),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int|
                0 <= k < i ==> !((#[trigger] grants@[k]).owner == owner && grants@[k].number
                    == number),
        decreases grants.len() - i,
    {
        if grants[i].owner == owner && grants[i].number == number {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_log(logs: &Vec<Log>, owner: u64) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < logs@.len() && logs@[i as int].owner == owner,
        found is None ==> forall|i: int| 0 <= i < logs@.len() ==> (#[trigger] logs@[i]).owner != owner,
{
    let mut i: usize = 0;
    while i < logs.len()
        invariant
            i <= logs.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] logs@[k]).owner != owner,
        decreases logs.len() - i,
    {
        if logs[i].owner == owner {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether any grant is on a node at, above or below `node`.
fn taken(grants: &Vec<Grant>, node: &Node) -> (result: bool)
    ensures
        !result ==> forall|i: int|
            0 <= i < grants@.len() ==> !super::overlapping((#[trigger] grants@[i]).node@, node@),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < i ==> !super::overlapping((#[trigger] grants@[k]).node@, node@),
        decreases grants.len() - i,
    {
        if overlaps(&grants[i].node, node) {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether someone waits for, or contended, anything overlapping `node`.
fn contended(s: &Server, node: &Node, now: u64) -> bool {
    let mut i: usize = 0;
    while i < s.waiters.len()
        decreases s.waiters.len() - i,
    {
        if overlaps(&s.waiters[i].node, node) {
            return true;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < s.cooled.len()
        decreases s.cooled.len() - i,
    {
        if now < s.cooled[i].until && overlaps(&s.cooled[i].node, node) {
            return true;
        }
        i += 1;
    }
    false
}

fn in_use(node: &Node, busy: &Vec<Node>) -> bool {
    let mut i: usize = 0;
    while i < busy.len()
        decreases busy.len() - i,
    {
        if is_covered(node, &busy[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// How many holders' unsent changes the volume has promised room for, not
/// counting `but`. The caller keeps this much from plain writers.
pub fn promised(grants: &Vec<Grant>, but: u64) -> u64 {
    let mut owners: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < grants.len()
        decreases grants.len() - i,
    {
        if grants[i].owner != but {
            owners = with(owners, grants[i].owner);
        }
        i += 1;
    }
    owners.len() as u64
}

/// The lease of `owner`, started now, and where its log stands. A new log
/// starts at `floor`.
fn renewed(logs: Vec<Log>, owner: u64, floor: u64, now: u64) -> (result: (Vec<Log>, u64))
    requires
        forall|i: int| 0 <= i < logs@.len() ==> (#[trigger] logs@[i]).durable <= logs@[i].applied,
    ensures
        forall|i: int| 0 <= i < result.0@.len() ==> (#[trigger] result.0@[i]).durable <= result.0@[i].applied,
        forall|i: int|
            0 <= i < result.0@.len() ==> (#[trigger] result.0@[i]).owner == owner || (i < logs@.len()
                && result.0@[i].owner == logs@[i].owner),
        (forall|i: int| 0 <= i < logs@.len() ==> (#[trigger] logs@[i]).owner != owner) ==> result.1
            == floor,
{
    let ghost before = logs@;
    let mut logs = logs;
    let deadline = now.saturating_add(LEASE_MS);
    match find_log(&logs, owner) {
        Some(i) => {
            let log = logs[i];
            logs.set(i, Log { deadline, ..log });
            (logs, log.applied)
        },
        None => {
            logs.push(Log { owner, applied: floor, durable: floor, deadline });
            assert forall|k: int| 0 <= k < before.len() implies #[trigger] logs@[k] == before[k] by {}
            (logs, floor)
        },
    }
}

struct Ask {
    owner: u64,
    node: Node,
    busy: Vec<Node>,
    revoked: bool,
    room: u64,
}

fn grant(s: Server, ask: Ask, now: u64) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last >= s.last,
        !result.1.sync,
        result.1.reply matches Reply::Granted { upto, .. } ==> ((forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] s.logs@[i]).owner != ask.owner) ==> upto
            == s.floor),
        result.1.reply matches Reply::Granted { number, .. } ==> number > s.last && result.0.last
            == number && live(result.0, ask.owner, number) && !s.grace && !ask.revoked
            && !s.sleeping@.contains(ask.owner) && (forall|i: int|
            0 <= i < s.grants@.len() ==> !super::overlapping((#[trigger] s.grants@[i]).node@, ask.node@)),
        forall|i: int|
            0 <= i < result.0.grants@.len() ==> s.grants@.contains(
                #[trigger] result.0.grants@[i],
            ) || result.0.grants@[i].number > s.last,
        result.1.reply is Refused ==> result.0 == s,
        result.1.reply is Granted ==> s.grants@.len() < MAX_GRANTS,
        !(result.1.reply is Refused) ==> result.1.reply is Granted,
{
    let refused = Out { reply: Reply::Refused, sync: false };
    if s.grace || s.last == u64::MAX || s.grants.len() >= MAX_GRANTS || ask.revoked || listed(&s.sleeping, ask.owner) || taken(
        &s.grants,
        &ask.node,
    ) || in_use(&ask.node, &ask.busy) || contended(&s, &ask.node, now) || promised(
        &s.grants,
        ask.owner,
    ) >= ask.room {
        assert(kept(s.grants@, s.grants@));
        return (s, refused);
    }
    let mut s = s;
    let number = s.last + 1;
    s.last = number;
    let ghost before = s.grants@;
    let made = Grant { number, owner: ask.owner, node: ask.node };
    s.grants.push(made);
    assert(disjoint(s.grants@)) by {
        assert forall|a: int, b: int| 0 <= a < b < s.grants@.len() implies !super::overlapping(
            (#[trigger] s.grants@[a]).node@,
            (#[trigger] s.grants@[b]).node@,
        ) && s.grants@[a].number != s.grants@[b].number by {
            assert(s.grants@[a] == before[a]);
            if b < before.len() {
                assert(s.grants@[b] == before[b]);
            } else {
                assert(s.grants@[b] == made);
            }
        }
    }
    assert(s.grants@[before.len() as int] == made);
    assert forall|i: int| 0 <= i < s.grants@.len() implies before.contains(
        #[trigger] s.grants@[i],
    ) || s.grants@[i].number > number - 1 by {
        if i < before.len() {
            assert(s.grants@[i] == before[i]);
        }
    }
    proof {
        pushed(before, made);
    }
    let ghost logs = s.logs@;
    assert(has_owner(s.grants@, ask.owner));
    let (rows, upto) = renewed(s.logs, ask.owner, s.floor, now);
    s.logs = rows;
    (s, Out { reply: Reply::Granted { number, upto }, sync: false })
}

/// The first grant in the way of any of `touched`.
fn blocker(grants: &Vec<Grant>, who: u64, touched: &Vec<Node>, moves: bool) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < grants@.len(),
        found is None ==> forall|i: int, t: int|
            0 <= i < grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            ),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int, t: int|
                0 <= k < i && 0 <= t < touched@.len() ==> !in_the_way(
                    #[trigger] grants@[k],
                    who,
                    (#[trigger] touched@[t])@,
                    moves,
                ),
        decreases grants.len() - i,
    {
        let grant = &grants[i];
        let mut t: usize = 0;
        while t < touched.len()
            invariant
                i < grants.len(),
                *grant == grants@[i as int],
                t <= touched.len(),
                forall|u: int|
                    0 <= u < t ==> !in_the_way(*grant, who, (#[trigger] touched@[u])@, moves),
            decreases touched.len() - t,
        {
            if (grant.owner != who && is_covered(&grant.node, &touched[t])) || (moves && is_covered(
                &touched[t],
                &grant.node,
            )) {
                return Some(i);
            }
            t += 1;
        }
        i += 1;
    }
    None
}

fn forget(waiters: Vec<Waiter>, who: u64) -> Vec<Waiter> {
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len(),
        decreases waiters.len() - i,
    {
        if waiters[i].who == who {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters
}

/// `who` asked for `node` again.
fn waiting(waiters: Vec<Waiter>, who: u64, node: &Node, until: u64) -> Vec<Waiter> {
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len(),
        decreases waiters.len() - i,
    {
        if waiters[i].who == who && is_covered(&waiters[i].node, node) && is_covered(
            node,
            &waiters[i].node,
        ) {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters.push(Waiter { who, node: node.clone(), until });
    waiters
}

/// Waiters that have stopped asking go.
fn gave_up(waiters: Vec<Waiter>, now: u64) -> Vec<Waiter> {
    let mut waiters = waiters;
    let mut i: usize = 0;
    while i < waiters.len()
        invariant
            i <= waiters.len(),
        decreases waiters.len() - i,
    {
        if waiters[i].until <= now {
            let _dropped = waiters.remove(i);
        } else {
            i += 1;
        }
    }
    waiters
}

fn cool(cooled: Vec<Cooled>, node: &Node, until: u64) -> Vec<Cooled> {
    let mut cooled = cooled;
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled.len(),
        decreases cooled.len() - i,
    {
        if is_covered(&cooled[i].node, node) && is_covered(node, &cooled[i].node) {
            let _dropped = cooled.remove(i);
        } else {
            i += 1;
        }
    }
    cooled.push(Cooled { node: node.clone(), until });
    cooled
}

fn access(s: Server, who: u64, touched: Vec<Node>, moves: bool, now: u64) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Admit || result.1.reply is Wait,
        result.1.reply is Admit ==> result.0.grants == s.grants && forall|i: int, t: int|
            0 <= i < s.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] s.grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            ),
{
    let mut s = s;
    assert(kept(s.grants@, s.grants@));
    let found = blocker(&s.grants, who, &touched, moves);
    let i = match found {
        None => {
            s.waiters = forget(s.waiters, who);
            return (s, Out { reply: Reply::Admit, sync: false });
        },
        Some(i) => i,
    };
    let owner = s.grants[i].owner;
    let number = s.grants[i].number;
    let until = now.saturating_add(COOL_MS);
    s.cooled = cool(s.cooled, &s.grants[i].node, until);
    let ghost listed = s.recalled@;
    s.recalled = with(s.recalled, number);
    assert forall|k: int| 0 <= k < s.recalled@.len() implies numbers(s.grants@, #[trigger] s.recalled@[k]) by {
        if s.recalled@[k] == number {
            assert(s.grants@[i as int].number == number);
        } else {
            let j = choose|j: int| 0 <= j < listed.len() && listed[j] == s.recalled@[k];
            assert(numbers(s.grants@, listed[j]));
        }
    }
    let ghost recalled = s.recalled;
    let ghost grants = s.grants;
    let ghost logs = s.logs;
    let ghost last = s.last;
    let mut t: usize = 0;
    while t < touched.len()
        invariant
            t <= touched.len(),
            s.grants == grants,
            s.logs == logs,
            s.last == last,
            s.recalled == recalled,
        decreases touched.len() - t,
    {
        s.waiters = waiting(s.waiters, who, &touched[t], now.saturating_add(LEASE_MS));
        t += 1;
    }
    let over = match find_log(&s.logs, owner) {
        Some(l) => s.logs[l].deadline <= now,
        None => true,
    };
    if over {
        s.grants = end_owner(s.grants, owner);
        s = settle(s);
    }
    (s, Out { reply: Reply::Wait, sync: over })
}

/// Recall everything `owner` holds.
fn recall_all(grants: &Vec<Grant>, recalled: Vec<u64>, owner: u64) -> (result: Vec<u64>)
    requires
        forall|i: int| 0 <= i < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[i]),
    ensures
        forall|i: int| 0 <= i < result@.len() ==> numbers(grants@, #[trigger] result@[i]),
{
    let mut recalled = recalled;
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < recalled@.len() ==> numbers(grants@, #[trigger] recalled@[k]),
        decreases grants.len() - i,
    {
        if grants[i].owner == owner {
            let ghost listed = recalled@;
            let number = grants[i].number;
            recalled = with(recalled, number);
            assert forall|k: int| 0 <= k < recalled@.len() implies numbers(grants@, #[trigger] recalled@[k]) by {
                if recalled@[k] == number {
                    assert(grants@[i as int].number == number);
                } else {
                    let j = choose|j: int| 0 <= j < listed.len() && listed[j] == recalled@[k];
                    assert(numbers(grants@, listed[j]));
                }
            }
        }
        i += 1;
    }
    recalled
}

fn expire(cooled: Vec<Cooled>, now: u64) -> Vec<Cooled> {
    let mut cooled = cooled;
    let mut i: usize = 0;
    while i < cooled.len()
        invariant
            i <= cooled.len(),
        decreases cooled.len() - i,
    {
        if cooled[i].until <= now {
            let _dropped = cooled.remove(i);
        } else {
            i += 1;
        }
    }
    cooled
}

/// Events that only change who may be granted, and the platform's.
fn platform(s: Server, event: Event, now: u64) -> (result: (Server, Out))
    requires
        inv(s),
        event is WillSleep || event is Woke || event is Stopped || event is Gone
            || event is GraceOver || event is Tick,
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Done,
{
    let mut s = s;
    let mut sync = false;
    assert(kept(s.grants@, s.grants@));
    match event {
        Event::WillSleep { owner } => {
            s.sleeping = with(s.sleeping, owner);
            s.recalled = recall_all(&s.grants, s.recalled, owner);
        },
        Event::Woke { owner } => {
            s.sleeping = without(s.sleeping, owner);
        },
        Event::Stopped { owner } => {
            s.grants = end_owner(s.grants, owner);
            s.waiters = forget(s.waiters, owner);
            s.sleeping = without(s.sleeping, owner);
            s = settle(s);
            sync = true;
        },
        Event::Gone { who } => {
            s.waiters = forget(s.waiters, who);
        },
        Event::GraceOver => {
            s.grace = false;
        },
        _ => {
            s.cooled = expire(s.cooled, now);
            s.waiters = gave_up(s.waiters, now);
        },
    }
    (s, Out { reply: Reply::Done, sync })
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
pub fn step(s: Server, event: Event, now: u64) -> (result: (Server, Out))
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
        // A number that is not live for its sender moves nothing.
        event matches Event::Change { owner, number, .. } ==> (!live(s, owner, number) ==> result.0 == s
            && result.1.reply == (Reply::Stale { number })),
        event matches Event::Sync { owner, number } ==> (!live(s, owner, number) ==> result.0 == s
            && result.1.reply == (Reply::Stale { number })),
        event matches Event::Renew { owner, number } ==> (!live(s, owner, number) ==> result.0 == s
            && result.1.reply == (Reply::Stale { number })),
        // A change is applied only as the next position of a live sender.
        result.1.reply matches Reply::Apply { upto } ==> (event matches Event::Change {
            owner,
            number,
            seq,
        } && upto == seq && live(s, owner, number) && exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && seq
                == s.logs@[i].applied + 1 && result.0.logs@ == s.logs@.update(
                i,
                Log { applied: seq, ..s.logs@[i] },
            )),
        // What is reported synced is durable once the volume is.
        result.1.reply matches Reply::Synced { upto } ==> (event matches Event::Sync {
            owner,
            ..
        } && result.1.sync && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner && upto
                == result.0.logs@[i].durable),
        // An access runs only with no grant in its way.
        result.1.reply is Admit ==> (event matches Event::Access { who, touched, moves }
            && forall|i: int, t: int|
            0 <= i < s.grants@.len() && 0 <= t < touched@.len() ==> !in_the_way(
                #[trigger] s.grants@[i],
                who,
                (#[trigger] touched@[t])@,
                moves,
            )),
{
    match event {
        Event::Grant { owner, node, busy, revoked, room } => grant(
            s,
            Ask { owner, node, busy, revoked, room },
            now,
        ),
        Event::Access { who, touched, moves } => access(s, who, touched, moves, now),
        Event::Change { owner, number, seq } => change(s, owner, number, seq),
        Event::Sync { owner, number } => sync(s, owner, number),
        Event::Release { owner, number } => release(s, owner, number),
        Event::Renew { owner, number } => renew(s, owner, number, now),
        Event::Restarted => {
            let next = restart(s, now);
            (next, Out { reply: Reply::Done, sync: false })
        },
        other => platform(s, other, now),
    }
}

}
