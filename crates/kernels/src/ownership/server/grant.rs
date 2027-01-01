//! Giving a grant.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::asleep;
#[cfg(verus_keep_ghost)]
use super::cooling::contended;
#[cfg(verus_keep_ghost)]
use super::lend::waited_on;
use super::lend::{lend, prefix, why};
use super::list::{find_log, listed_asleep};
#[cfg(verus_keep_ghost)]
use super::list::{no_more, pushed};
use super::log::put;
use super::{CLIENT_GRANTS, Grant, Log, MAX_CHAINS, MAX_GRANTS, MAX_LOGS, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{disjoint, folders, has_owner, holding, inv, live};
use crate::ownership::room::{Disk, Promise, client_spent, offer, promised, promised_to, spent};
#[cfg(verus_keep_ghost)]
use crate::ownership::room::{LEAST, capped, half_spent, kept_by, kept_for, less};
use crate::ownership::{Boot, GrantId, Millis, Node, OwnerId, Position, Principal, is_covered};
#[cfg(verus_keep_ghost)]
use crate::ownership::{NodeId, covers, overlapping};

verus! {

/// Why a GRANT was refused. Exactly one is given, and it holds
/// ([`refused_for`]); where several do, the first of this list.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Reason {
    /// The owner's log takes nothing more, or is another boot's.
    Log,
    /// The chain was read before a move that has since ended.
    Moved,
    /// The server has just restarted.
    Grace,
    /// The client has had its share: of the export's grants
    /// ([`CLIENT_GRANTS`](super::CLIENT_GRANTS)), or of the room kept for
    /// grants, half of what is free. One under both is never refused for
    /// this, so once the grants others hold are given back or ended (the fair
    /// run of the model) it is granted.
    Share,
    /// The table has its most grants, logs or folders in grants' chains, or
    /// has no number left.
    MaxGrants,
    /// State of the owner's was revoked and it has not heard.
    Revoked,
    /// The owner announced a sleep.
    Sleeping,
    /// The volume can promise no more unsent changes.
    NoRoom,
    /// The asker holds a grant over it.
    OverlapOwn,
    /// Another owner does.
    OverlapOther,
    /// Something in use has a folder that is not known.
    BusyUnplaced,
    /// A request is running on something at or below it.
    BusyRunning,
    /// Another client has something at or below it open or locked.
    BusyHeld,
    /// A move is running at, above or below it.
    Moving,
    /// Another one waits for it.
    Waiter,
    /// Another one touched it lately.
    Cooled,
}

/// Something in `nodes` lies at or below `chain`.
pub open spec fn used_below(nodes: Seq<Node>, chain: Seq<crate::ownership::NodeId>) -> bool {
    exists|i: int| 0 <= i < nodes.len() && covers(chain, (#[trigger] nodes[i])@)
}

/// Something in `nodes` has a folder that is not known.
pub open spec fn unplaced(nodes: Seq<Node>) -> bool {
    exists|i: int| 0 <= i < nodes.len() && (#[trigger] nodes[i])@.len() == 0
}

/// Whether what `reason` says is so, of the table and of what was asked.
pub open spec fn refused_for(s: Server, ask: Ask, reason: Reason, now: Millis) -> bool {
    let chain = ask.chain@;
    match reason {
        Reason::Log => exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == ask.owner && (s.logs@[i].failed
                is Some || s.logs@[i].unsaved || s.logs@[i].ending || s.logs@[i].fenced is Some
                || !s.logs@[i].heard || s.logs@[i].boot != ask.boot),
        Reason::Moved => ask.stale,
        Reason::Grace => s.grace || ask.grace,
        Reason::Share => holding(s.grants@, ask.principal) >= CLIENT_GRANTS || {
            let own = kept_by(s.grants@, s.rooms@, ask.principal);
            half_spent(ask.free, Disk { blocks: capped(own.0), inodes: capped(own.1) })
        },
        Reason::MaxGrants => s.grants@.len() >= MAX_GRANTS || s.last.0 == u64::MAX || folders(
            s.grants@,
        ) + chain.len() > MAX_CHAINS || (s.logs@.len() >= MAX_LOGS && forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] s.logs@[i]).owner != ask.owner),
        Reason::Revoked => ask.revoked,
        Reason::Sleeping => asleep(s.sleeping@, ask.owner),
        Reason::NoRoom => {
            let kept = kept_for(s.grants@, s.rooms@, None);
            less(ask.free.blocks as int, capped(kept.0) as int) / 2 < LEAST.blocks || less(
                ask.free.inodes as int,
                capped(kept.1) as int,
            ) / 2 < LEAST.inodes
        },
        Reason::OverlapOwn => exists|i: int|
            0 <= i < s.grants@.len() && (#[trigger] s.grants@[i]).owner == ask.owner && overlapping(
                s.grants@[i].node@,
                chain,
            ),
        Reason::OverlapOther => exists|i: int|
            0 <= i < s.grants@.len() && (#[trigger] s.grants@[i]).owner != ask.owner && overlapping(
                s.grants@[i].node@,
                chain,
            ),
        Reason::BusyRunning => used_below(ask.busy@, chain),
        Reason::BusyHeld => used_below(ask.held@, chain),
        Reason::BusyUnplaced => chain.len() == 0 || unplaced(ask.busy@) || unplaced(ask.held@),
        Reason::Moving => passes(ask.taking@, chain) || exists|i: int|
            0 <= i < ask.moving@.len() && overlapping((#[trigger] ask.moving@[i])@, chain),
        Reason::Waiter => waited_on(s.waiters@, ask.owner, chain),
        Reason::Cooled => contended(s.cooled@, chain, now),
    }
}

pub struct Ask {
    pub owner: OwnerId,
    pub principal: Principal,
    pub boot: Boot,
    pub chain: Node,
    pub busy: Vec<Node>,
    pub held: Vec<Node>,
    pub moving: Vec<Node>,
    pub taking: Vec<Node>,
    pub revoked: bool,
    /// State still waits for somebody to reclaim: what it has yet to be given
    /// back is in no list of what is used.
    pub grace: bool,
    pub stale: bool,
    pub free: Disk,
}

/// Whether `chain` goes through one of `folders` to something below it.
pub open spec fn passes(folders: Seq<Node>, chain: Seq<NodeId>) -> bool {
    exists|i: int|
        0 <= i < folders.len() && covers((#[trigger] folders[i])@, chain) && folders[i]@.len()
            < chain.len()
}

fn passed(folders: &Vec<Node>, chain: &Node) -> (result: bool)
    ensures
        result == passes(folders@, chain@),
{
    let mut i: usize = 0;
    while i < folders.len()
        invariant
            i <= folders.len(),
            forall|k: int|
                0 <= k < i ==> !(covers((#[trigger] folders@[k])@, chain@) && folders@[k]@.len()
                    < chain@.len()),
        decreases folders.len() - i,
    {
        if folders[i].len() < chain.len() && is_covered(&folders[i], chain) {
            return true;
        }
        i += 1;
    }
    false
}

/// How many of the grants are `client`'s.
fn held_by(grants: &Vec<Grant>, client: Principal) -> (count: usize)
    ensures
        count == holding(grants@, client),
{
    let mut count: usize = 0;
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants@.len(),
            count <= i,
            count == holding(grants@.take(i as int), client),
        decreases grants@.len() - i,
    {
        assert(grants@.take(i + 1).drop_last() =~= grants@.take(i as int));
        if grants[i].principal.0 == client.0 {
            count += 1;
        }
        i += 1;
    }
    assert(grants@.take(i as int) =~= grants@);
    count
}

/// Whether one more grant over `chain`, or one more log, is more than a saved
/// table may hold.
fn crowded(s: &Server, new_log: bool, chain: usize) -> (result: bool)
    requires
        inv(*s),
    ensures
        result == (folders(s.grants@) + chain > MAX_CHAINS || (new_log && s.logs@.len()
            >= MAX_LOGS)),
{
    let mut sum: usize = 0;
    let mut i: usize = 0;
    while i < s.grants.len()
        invariant
            i <= s.grants@.len(),
            sum == folders(s.grants@.take(i as int)),
            folders(s.grants@) <= MAX_CHAINS,
        decreases s.grants@.len() - i,
    {
        proof {
            no_more(s.grants@, i + 1);
        }
        assert(s.grants@.take(i + 1).drop_last() =~= s.grants@.take(i as int));
        sum += s.grants[i].node.len();
        i += 1;
    }
    assert(s.grants@.take(i as int) =~= s.grants@);
    chain > MAX_CHAINS - sum || (new_log && s.logs.len() >= MAX_LOGS)
}

pub(super) fn grant(s: Server, ask: Ask, now: Millis) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last.0 >= s.last.0,
        result.1 is Refused || result.1 is Granted || result.1 is NotYours,
        // A refusal names what holds.
        result.1 matches Reply::Refused(reason) ==> refused_for(s, ask, reason, now),
        !(result.1 is Granted) ==> result.0 == s,
        // The asker's grants keep at most half of what is free.
        result.1 matches Reply::Granted { room, .. } ==> room.blocks + capped(
            kept_by(s.grants@, s.rooms@, ask.principal).0,
        ) <= ask.free.blocks / 2 && room.inodes + capped(
            kept_by(s.grants@, s.rooms@, ask.principal).1,
        ) <= ask.free.inodes / 2,
        // One more of the asker's, which was under its share, and no other's.
        result.1 is Granted ==> holding(s.grants@, ask.principal) < CLIENT_GRANTS && forall|
            client: Principal,
        | #[trigger] holding(result.0.grants@, client) == holding(s.grants@, client) + if client
            == ask.principal {
            1int
        } else {
            0int
        },
        result.1 is Granted ==> !super::fenced(s.logs@, ask.owner),
        // Never more than is free and not promised.
        result.1 matches Reply::Granted { room, .. } ==> room.blocks + capped(
            kept_for(s.grants@, s.rooms@, None).0,
        ) <= ask.free.blocks && room.inodes + capped(kept_for(s.grants@, s.rooms@, None).1)
            <= ask.free.inodes,
        result.1 matches Reply::Granted { number, depth, .. } ==> number.0 > s.last.0
            && result.0.last == number && live(result.0, ask.owner, number) && !s.grace
            && !ask.grace
            && !ask.revoked && !asleep(s.sleeping@, ask.owner) && s.grants@.len() < MAX_GRANTS
            && !ask.stale && !passes(ask.taking@, ask.chain@) && 1 <= depth <= ask.chain@.len() && (forall|i: int|
            0 <= i < s.grants@.len() ==> !crate::ownership::overlapping(
                (#[trigger] s.grants@[i]).node@,
                ask.chain@.subrange(0, depth as int),
            )) && (forall|k: int|
            0 <= k < ask.moving@.len() ==> !crate::ownership::overlapping(
                (#[trigger] ask.moving@[k])@,
                ask.chain@.subrange(0, depth as int),
            )) && (forall|k: int| 0 <= k < ask.busy@.len() ==> (#[trigger] ask.busy@[k])@.len() > 0)
            && (forall|k: int| 0 <= k < ask.held@.len() ==> (#[trigger] ask.held@[k])@.len() > 0),
        forall|i: int|
            0 <= i < s.grants@.len() ==> result.0.grants@.contains(#[trigger] s.grants@[i]),
        forall|i: int|
            0 <= i < result.0.grants@.len() ==> s.grants@.contains(
                #[trigger] result.0.grants@[i],
            ) || result.0.grants@[i].number.0 > s.last.0,
{
    assert forall|i: int| 0 <= i < s.grants@.len() implies s.grants@.contains(
        #[trigger] s.grants@[i],
    ) by {}
    // What a grant made now would be given.
    let own = promised_to(&s.grants, &s.rooms, ask.principal);
    let offered = offer(ask.free, promised(&s.grants, &s.rooms, None), own);
    let row = find_log(&s.logs, ask.owner);
    assert forall|k: int|
        0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == ask.owner implies row
        == Some(k as usize) by {
        if let Some(i) = row {
            if k < i {
                assert(s.logs@[k].owner != s.logs@[i as int].owner);
            } else if k > i {
                assert(s.logs@[i as int].owner != s.logs@[k].owner);
            }
        }
    }
    // A log that takes nothing more, or another boot's, is not granted on.
    if let Some(i) = row {
        let log = s.logs[i];
        if log.principal.0 != ask.principal.0 {
            return (s, Reply::NotYours);
        }
        if log.failed.is_some() || log.unsaved || log.ending || log.fenced.is_some() || !log.heard
            || log.boot.0 != ask.boot.0 {
            assert(s.logs@[i as int].owner == ask.owner);
            return (s, Reply::Refused(Reason::Log));
        }
    }
    let unmet = if ask.stale {
        Some(Reason::Moved)
    } else if passed(&ask.taking, &ask.chain) {
        // A name is being taken in a folder on the way: what is asked for may
        // be what it names by now.
        Some(Reason::Moving)
    } else if s.grace || ask.grace {
        Some(Reason::Grace)
    } else if held_by(&s.grants, ask.principal) >= CLIENT_GRANTS || client_spent(ask.free, own) {
        Some(Reason::Share)
    } else if s.last.0 == u64::MAX || s.grants.len() >= MAX_GRANTS || crowded(
        &s,
        row.is_none(),
        ask.chain.len(),
    ) {
        Some(Reason::MaxGrants)
    } else if ask.revoked {
        Some(Reason::Revoked)
    } else if listed_asleep(&s.sleeping, ask.owner) {
        Some(Reason::Sleeping)
    } else if offered.is_none() {
        // Every grant has room of its own kept, an owner's second one too: it
        // may answer alone under each.
        Some(Reason::NoRoom)
    } else {
        None
    };
    if let Some(reason) = unmet {
        return (s, Reply::Refused(reason));
    }
    // A chain that is not known names no folder to lend.
    if ask.chain.len() == 0 {
        return (s, Reply::Refused(Reason::BusyUnplaced));
    }
    let Some(depth) = lend(&s, &ask.busy, &ask.held, &ask.moving, ask.owner, &ask.chain, now) else {
        assert(ask.chain@.subrange(0, ask.chain@.len() as int) =~= ask.chain@);
        let reason = why(&s, &ask, now);
        return (s, Reply::Refused(reason));
    };
    let node = prefix(&ask.chain, depth);
    // One that asks is here: what it is given now is not for the taking.
    let mut s = match row {
        Some(i) if s.logs[i].lapsed => {
            assert(super::sound(s.logs@[i as int]));
            let log = s.logs[i];
            put(s, i, Log { lapsed: false, ..log })
        },
        _ => s,
    };
    let number = GrantId(s.last.0 + 1);
    s.last = number;
    // Refused above where there is none.
    let room = match offered {
        Some(room) => room,
        None => Disk { blocks: 0, inodes: 0 },
    };
    // The rows of grants that are gone go with this.
    s.rooms = spent(&s.grants, &s.rooms, GrantId(0), Disk { blocks: 0, inodes: 0 });
    s.rooms.push(Promise { number, left: room });
    let ghost before = s.grants@;
    let made = Grant { number, owner: ask.owner, principal: ask.principal, node };
    s.grants.push(made);
    assert(disjoint(s.grants@)) by {
        assert forall|a: int, b: int| 0 <= a < b < s.grants@.len() implies !crate::ownership::overlapping(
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
    ) || s.grants@[i].number.0 > number.0 - 1 by {
        if i < before.len() {
            assert(s.grants@[i] == before[i]);
        }
    }
    assert forall|i: int| 0 <= i < before.len() implies s.grants@.contains(#[trigger] before[i]) by {
        assert(s.grants@[i] == before[i]);
    }
    proof {
        pushed(before, made);
    }
    assert(s.grants@.drop_last() =~= before);
    assert(has_owner(s.grants@, ask.owner));
    let upto = match row {
        Some(i) => s.logs[i].applied,
        None => {
            let ghost logs = s.logs@;
            let floor = s.floor;
            s.logs.push(
                Log {
                    owner: ask.owner,
                    principal: ask.principal,
                    boot: ask.boot,
                    started: floor,
                    applied: floor,
                    durable: floor,
                    failed: None,
                    flushing: false,
                    restarted: false,
                    unsaved: false,
                    ending: false,
                    lapsed: false,
                    fenced: None,
                    heard: true,
                    asked: Position(0),
                },
            );
            assert forall|k: int| 0 <= k < logs.len() implies #[trigger] s.logs@[k] == logs[k] by {}
            floor
        },
    };
    (s, Reply::Granted { number, depth, upto, room })
}
}
