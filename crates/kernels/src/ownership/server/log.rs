//! A holder's log here: what is told to run, what ran and what waits.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::end::same_running;
use super::end::{Which, drop_grants, ended};
#[cfg(verus_keep_ghost)]
use super::list::with;
use super::list::{find_grant, find_log};
use super::overdue::moved_on;
#[cfg(verus_keep_ghost)]
use super::{Event, ending, explained, has_owner, inv, kept, live, running, sound, told};
use super::{Failure, Log, Names, Out, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{replaying, wants};
#[cfg(verus_keep_ghost)]
use crate::ownership::room::fits;
use crate::ownership::room::{Disk, charged, fits_room};
use crate::ownership::{Boot, GrantId, Millis, OwnerId, Position};

verus! {

/// Replace row `i`, keeping whose it is.
pub(super) fn put(s: Server, i: usize, log: Log) -> (result: Server)
    requires
        inv(s),
        i < s.logs@.len(),
        log.owner == s.logs@[i as int].owner,
        sound(log),
        log.started.0 > log.applied.0 ==> has_owner(s.grants@, log.owner),
        // There is no way back for an overdue owner.
        s.logs@[i as int].fenced is Some ==> log.fenced == s.logs@[i as int].fenced,
    ensures
        inv(result),
        result.logs@ == s.logs@.update(i as int, log),
        result.grants == s.grants,
        result.last == s.last,
        result.floor == s.floor,
        result.recalled == s.recalled,
        result.waiters == s.waiters,
        result.cooled == s.cooled,
        result.sleeping == s.sleeping,
        result.stalls == s.stalls,
        result.rooms == s.rooms,
        result.taken == s.taken,
        result.grace == s.grace,
        result.lease == s.lease,
{
    let mut s = s;
    let ghost before = s.logs@;
    s.logs.set(i, log);
    assert(s.logs@ == before.update(i as int, log));
    assert forall|k: int| 0 <= k < s.logs@.len() implies sound(#[trigger] s.logs@[k]) && (
    s.logs@[k].started.0 > s.logs@[k].applied.0 ==> has_owner(s.grants@, s.logs@[k].owner)) by {
        if k != i {
            assert(s.logs@[k] == before[k]);
        }
    }
    assert forall|a: int, b: int| 0 <= a < b < s.logs@.len() implies (#[trigger] s.logs@[a]).owner
        != (#[trigger] s.logs@[b]).owner by {
        assert(s.logs@[a].owner == before[a].owner);
        assert(s.logs@[b].owner == before[b].owner);
    }
    s
}

/// The row of a live sender.
fn row(s: &Server, owner: OwnerId, number: GrantId) -> (found: Option<usize>)
    ensures
        found matches Some(i) ==> i < s.logs@.len() && s.logs@[i as int].owner == owner && live(
            *s,
            owner,
            number,
        ),
{
    find_grant(&s.grants, owner, number)?;
    find_log(&s.logs, owner)
}

pub(super) fn change(
    s: Server,
    owner: OwnerId,
    boot: Boot,
    number: GrantId,
    seq: Position,
    took: Disk,
) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        !live(s, owner, number) ==> result.0 == s && result.1 == (Reply::Stale { number }),
        // Only a change within its grant's room runs.
        result.1 is Apply ==> fits(s.rooms@, number, took),
        result.1 is NoRoom ==> !fits(s.rooms@, number, took),
        (result.1 matches Reply::Apply { seq: run } ==> run == seq) && (result.1 matches Reply::NoRoom {
            seq: run,
        } ==> run == seq),
        result.1 is Apply || result.1 is NoRoom ==> live(s, owner, number)
            && (exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && seq.0
                == s.logs@[i].started.0 + 1) && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner
                && result.0.logs@[i].boot == boot && result.0.logs@[i].started == seq
                && result.0.logs@[i].applied.0 < seq.0,
        !(result.1 is Apply || result.1 is NoRoom) ==> result.0 == s,
        // None runs while the names are wanted.
        result.1 is NamesWanted ==> wants(s.logs@, owner) && replaying(s.logs@, owner),
        result.1 is Apply || result.1 is NoRoom ==> !wants(s.logs@, owner),
        // A change told to run is past the names a restart asks for.
        result.1 is Apply || result.1 is NoRoom ==> exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner
                && result.0.logs@[i].names is Done,
        !(result.1 is Synced || result.1 is Admit || result.1 is Flush || result.1 is Granted
            || result.1 is Renewed),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.0.logs@, o),
{
    let stale = Reply::Stale { number };
    let Some(i) = row(&s, owner, number) else {
        return (s, stale);
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    if log.ending || log.fenced.is_some() {
        return (s, stale);
    }
    // From a guest that has since booted again, or one not heard from.
    if boot.0 != log.boot.0 || !log.heard {
        return (s, Reply::Done);
    }
    if matches!(log.names, Names::Wanted) {
        assert(s.logs@[i as int].owner == owner);
        assert(replaying(s.logs@, owner));
        return (s, Reply::NamesWanted);
    }
    assert(!wants(s.logs@, owner)) by {
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies !(
        s.logs@[k].names is Wanted) by {
            if k < i {
                assert(s.logs@[k].owner != s.logs@[i as int].owner);
            } else if k > i {
                assert(s.logs@[i as int].owner != s.logs@[k].owner);
            }
        }
    }
    if seq.0 == 0 || seq.0 - 1 != log.started.0 {
        return (s, Reply::Position { upto: log.applied });
    }
    let ghost before = s;
    let s = put(s, i, Log { started: seq, lapsed: false, names: Names::Done, ..log });
    assert(s.logs@[i as int].owner == owner);
    assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] running(s.logs@, o) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started.0 > before.logs@[k].applied.0;
        assert(s.logs@[k].owner == o && s.logs@[k].started.0 > s.logs@[k].applied.0);
    }
    // One over its room is next in order all the same: it is told to fail.
    if !fits_room(&s.rooms, number, took) {
        return (s, Reply::NoRoom { seq });
    }
    (s, Reply::Apply { seq })
}

pub(super) fn finished(
    s: Server,
    owner: OwnerId,
    seq: Position,
    errno: Option<u32>,
    took: Option<(GrantId, Disk)>,
    now: Millis,
) -> (result: (
    Server,
    Out,
))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        !(result.1.reply is Apply || result.1.reply is Synced || result.1.reply is Stale
            || result.1.reply is Admit || result.1.reply is Granted || result.1.reply is Renewed),
        explained(s, Event::Finished { owner, seq, errno, took }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) && o != owner ==> #[trigger] has_owner(result.0.grants@, o),
{
    assert(kept(s.grants@, s.grants@));
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    let mut proceed = Vec::new();
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Out { reply: Reply::Done, proceed });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    // In order, and only what was told to run.
    if seq.0 == 0 || seq.0 - 1 != log.applied.0 || seq.0 > log.started.0 {
        return (s, Out { reply: Reply::Done, proceed });
    }
    let mut next = match errno {
        None => Log { applied: seq, ..log },
        // Nothing after it runs.
        Some(errno) => Log {
            started: log.applied,
            // What cannot be done as promised ends the owner: it sends nothing
            // more, and nobody is to wait on it.
            ending: true,
            failed: if log.failed.is_some() {
                log.failed
            } else {
                Some(Failure { position: seq, errno })
            },
            ..log
        },
    };
    // Whoever waited for this much hears of it.
    if next.asked.0 != 0 && (next.applied.0 >= next.asked.0 || next.failed.is_some()) {
        next.asked = Position(0);
        proceed.push(owner);
    }
    let ghost before = s;
    let mut s = put(s, i, next);
    // What it took leaves its grant's room as it counts as run.
    if let (None, Some((number, took))) = (errno, took) {
        s.rooms = charged(&s.grants, &s.rooms, &mut s.taken, owner, number, took);
    }
    // The change ran: its owner is getting on with giving back.
    let s = if errno.is_none() { moved_on(s, owner, now) } else { s };
    let ghost mid = s;
    // Nobody else's change stopped running.
    assert forall|o: OwnerId| running(before.logs@, o) && o != owner implies #[trigger] running(
        mid.logs@,
        o,
    ) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started.0 > before.logs@[k].applied.0;
        assert(mid.logs@[k] == before.logs@[k]);
    }
    assert forall|o: OwnerId| running(before.logs@, o) && o != owner implies #[trigger] has_owner(
        mid.grants@,
        o,
    ) by {
        assert(running(mid.logs@, o));
    }
    if !next.ending {
        let reply = match errno {
            Some(errno) => Reply::Failed { position: seq, errno },
            None => Reply::Done,
        };
        return (s, Out { reply, proceed });
    }
    let (after, done, proceed) = ended(s, i, proceed);
    assert(ending(before.logs@, owner) || errno is Some);
    assert forall|o: OwnerId| running(before.logs@, o) && o != owner implies #[trigger] has_owner(
        after.grants@,
        o,
    ) by {
        assert(running(mid.logs@, o));
    }
    let reply = match errno {
        Some(errno) if !matches!(done, Reply::Flush { .. }) => Reply::Failed { position: seq, errno },
        _ => done,
    };
    (after, Out { reply, proceed })
}

/// Change `seq`, the next to run, did not, and is to be told again: nothing
/// told to run from it on is running, and nothing else about the log moves.
/// What ran stays applied.
pub(super) fn postponed(s: Server, owner: OwnerId, seq: Position) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        result.last == s.last,
        result.grants == s.grants,
        result.logs@.len() == s.logs@.len(),
        // The position is never taken: what ran is what ran.
        forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] result.logs@[i]).applied == s.logs@[i].applied
                && result.logs@[i].durable == s.logs@[i].durable && result.logs@[i].owner
                == s.logs@[i].owner && result.logs@[i].failed == s.logs@[i].failed,
        // Only the owner's row moves, and only what was told to run.
        forall|i: int|
            0 <= i < s.logs@.len() && s.logs@[i].owner != owner ==> #[trigger] result.logs@[i]
                == s.logs@[i],
        forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] result.logs@[i]).started.0
                <= s.logs@[i].started.0 && result.logs@[i].started.0 >= s.logs@[i].applied.0,
{
    let Some(i) = find_log(&s.logs, owner) else {
        return s;
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    // Only the next change runs, and only if it was told to.
    if seq.0 == 0 || seq.0 - 1 != log.applied.0 || log.started.0 < seq.0 {
        return s;
    }
    let ghost before = s;
    let s = put(s, i, Log { started: log.applied, ..log });
    assert forall|k: int| 0 <= k < s.logs@.len() implies (#[trigger] s.logs@[k]).applied
        == before.logs@[k].applied && s.logs@[k].durable == before.logs@[k].durable
        && s.logs@[k].owner == before.logs@[k].owner && s.logs@[k].failed
        == before.logs@[k].failed by {
        if k != i as int {
            assert(s.logs@[k] == before.logs@[k]);
        }
    }
    assert forall|k: int|
        0 <= k < s.logs@.len() && before.logs@[k].owner != owner implies #[trigger] s.logs@[k]
        == before.logs@[k] by {
        if k == i as int {
            assert(before.logs@[k].owner == owner);
        }
    }
    assert forall|k: int| 0 <= k < s.logs@.len() implies (#[trigger] s.logs@[k]).started.0
        <= before.logs@[k].started.0 && s.logs@[k].started.0 >= before.logs@[k].applied.0 by {
        if k != i as int {
            assert(s.logs@[k] == before.logs@[k]);
        }
    }
    s
}

/// Flush only once everything asked for has run.
pub(super) fn sync(s: Server, owner: OwnerId, upto: Position) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.1 is Flush || result.1 is Failed || result.1 is Unknown || result.1 is Wait
            || result.1 is Done,
        result.1 matches Reply::Flush { upto: run, .. } ==> run.0 >= upto.0,
        // One at a time: a second would find nothing left to write and answer
        // before the first has committed.
        result.1 is Flush ==> forall|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner ==> !s.logs@[i].flushing,
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.0.logs@, o),
{
    let Some(i) = find_log(&s.logs, owner) else {
        // Nothing of it is here: what it still waits for never will be.
        let upto = s.floor;
        return (s, Reply::Unknown { boot: Boot(0), upto });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    if !log.heard {
        return (s, Reply::Done);
    }
    if log.applied.0 >= upto.0 {
        if log.flushing {
            return (s, Reply::Wait);
        }
        let ghost before = s;
        let s = put(s, i, Log { flushing: true, ..log });
        proof {
            same_running(before.logs@, s.logs@, i as int);
        }
        return (s, Reply::Flush { owner, upto: log.applied });
    }
    let asked = if log.asked.0 < upto.0 { upto } else { log.asked };
    let ghost before = s;
    let s = put(s, i, Log { asked, ..log });
    proof {
        same_running(before.logs@, s.logs@, i as int);
    }
    (s, Reply::Wait)
}

/// The holder hands over the opens and locks under a grant: taken only while
/// the grant is live, so nothing conflicting was given meanwhile.
pub(super) fn adopt(s: Server, owner: OwnerId, number: GrantId) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        result.0 == s,
        result.1 is Adopted || result.1 is Failed || result.1 is Stale,
        !live(s, owner, number) ==> result.1 == (Reply::Stale { number }),
        result.1 is Adopted ==> live(s, owner, number),
{
    let Some(i) = row(&s, owner, number) else {
        return (s, Reply::Stale { number });
    };
    let log = s.logs[i];
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    if log.ending || log.fenced.is_some() || !log.heard {
        return (s, Reply::Stale { number });
    }
    (s, Reply::Adopted { number })
}

pub(super) fn release(s: Server, owner: OwnerId, number: GrantId) -> (result: (Server, Out))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.1.reply is Released || result.1.reply is Wait,
        kept(result.0.grants@, s.grants@),
        result.1.reply is Released ==> !live(result.0, owner, number),
        // An overdue owner gives nothing back early: names it lent may still be
        // in use, and it has forgotten what it was told is gone.
        super::fenced(s.logs@, owner) && live(s, owner, number) ==> result.0 == s
            && result.1.reply is Wait,
        explained(s, Event::Release { owner, number }, result.0.grants@),
        told(s, result.0.grants@, result.1.proceed@),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    assert(kept(s.grants@, s.grants@));
    assert forall|k: int| 0 <= k < s.grants@.len() implies s.grants@.contains(#[trigger] s.grants@[k]) by {}
    assert forall|o: OwnerId| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started.0
                > s.logs@[k].applied.0;
    }
    let out = Reply::Released { number };
    let none = Vec::new();
    let Some(_) = find_grant(&s.grants, owner, number) else {
        return (s, Out { reply: out, proceed: none });
    };
    let row = find_log(&s.logs, owner);
    assert(super::fenced(s.logs@, owner) ==> row is Some && s.logs@[row->0 as int].fenced is Some) by {
        if super::fenced(s.logs@, owner) {
            let k = choose|k: int|
                0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner
                    && s.logs@[k].fenced is Some;
            let l = row->0 as int;
            if k < l {
                assert(s.logs@[k].owner != s.logs@[l].owner);
            } else if k > l {
                assert(s.logs@[l].owner != s.logs@[k].owner);
            }
        }
    }
    let over = match row {
        Some(l) => s.logs[l].fenced.is_some(),
        None => false,
    };
    if over {
        return (s, Out { reply: Reply::Wait, proceed: none });
    }
    // The last grant stays while a change runs.
    if let Some(l) = row {
        let log = s.logs[l];
        assert(sound(s.logs@[l as int]));
        if log.started.0 > log.applied.0 && !other_grant(&s, owner, number) {
            let ghost before = s;
            let s = put(s, l, Log { asked: log.started, ..log });
            proof {
                same_running(before.logs@, s.logs@, l as int);
                assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
                    assert(running(s.logs@, o));
                }
            }
            return (s, Out { reply: Reply::Wait, proceed: none });
        }
    }
    let ghost before = s;
    let (after, proceed) = drop_grants(s, owner, Which::One(number), none);
    proof {
        assert forall|k: int| 0 <= k < after.grants@.len() implies !((#[trigger] after.grants@[k]).owner
            == owner && after.grants@[k].number == number) by {
            assert(!super::end::selects(after.grants@[k], owner, Which::One(number)));
        }
        assert forall|o: OwnerId| running(before.logs@, o) implies #[trigger] has_owner(after.grants@, o) by {
            let k = choose|k: int|
                0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                    && before.logs@[k].started.0 > before.logs@[k].applied.0;
            let g = if o == owner {
                let l = row.unwrap() as int;
                if k < l {
                    assert(before.logs@[k].owner != before.logs@[l].owner);
                } else if k > l {
                    assert(before.logs@[l].owner != before.logs@[k].owner);
                }
                choose|g: int|
                    0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == owner
                        && before.grants@[g].number != number
            } else {
                choose|g: int| 0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == o
            };
            assert(!super::end::selects(before.grants@[g], owner, Which::One(number)));
            super::end::keeps(before.grants@, after.grants@, g, o);
        }
    }
    (after, Out { reply: out, proceed })
}

/// Whether `owner` has a grant besides `number`.
fn other_grant(s: &Server, owner: OwnerId, number: GrantId) -> (result: bool)
    ensures
        result ==> exists|g: int|
            0 <= g < s.grants@.len() && (#[trigger] s.grants@[g]).owner == owner
                && s.grants@[g].number != number,
{
    let mut i: usize = 0;
    while i < s.grants.len()
        decreases s.grants@.len() - i,
    {
        if s.grants[i].number.0 != number.0 && s.grants[i].owner.0 == owner.0 {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn renew(s: Server, owner: OwnerId, number: GrantId) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.0.stalls == s.stalls,
        result.1 is Renewed ==> !super::fenced(s.logs@, owner),
        result.1 is Renewed || result.1 is Failed || result.1 is Stale,
        !live(s, owner, number) ==> result.0 == s && result.1 == (Reply::Stale { number }),
        forall|o: OwnerId| running(s.logs@, o) ==> #[trigger] running(result.0.logs@, o),
{
    let Some(i) = row(&s, owner, number) else {
        return (s, Reply::Stale { number });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    if log.ending || log.fenced.is_some() {
        return (s, Reply::Stale { number });
    }
    assert(!super::fenced(s.logs@, owner)) by {
        assert forall|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == owner implies s.logs@[k].fenced
            is None by {
            if k < i {
                assert(s.logs@[k].owner != s.logs@[i as int].owner);
            } else if k > i {
                assert(s.logs@[i as int].owner != s.logs@[k].owner);
            }
        }
    }
    let ghost before = s;
    let s = put(s, i, Log { lapsed: false, ..log });
    proof {
        same_running(before.logs@, s.logs@, i as int);
    }
    (s, Reply::Renewed { number })
}

/// After a restart nothing volatile is left: what ran and was not made durable
/// is as if it had not, and nobody has said HELLO.
pub(super) fn restart(s: Server) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        result.last == s.last,
        result.grants == s.grants,
        result.grace,
        result.stalls@.len() == 0,
        result.logs@.len() == s.logs@.len(),
        forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] result.logs@[i]).started == s.logs@[i].durable
                && result.logs@[i].applied == s.logs@[i].durable && result.logs@[i].durable
                == s.logs@[i].durable && result.logs@[i].owner == s.logs@[i].owner
                && !result.logs@[i].heard && result.logs@[i].names is Wanted
                && !result.logs@[i].seated,
{
    let ghost before = s.logs@;
    let mut logs = s.logs;
    let mut i: usize = 0;
    while i < logs.len()
        invariant
            i <= logs.len() == before.len(),
            forall|k: int|
                0 <= k < i ==> (#[trigger] logs@[k]).started == before[k].durable && logs@[k].applied
                    == before[k].durable && logs@[k].durable == before[k].durable && logs@[k].owner
                    == before[k].owner && !logs@[k].heard && logs@[k].names is Wanted
                    && !logs@[k].seated,
            forall|k: int| i <= k < logs@.len() ==> #[trigger] logs@[k] == before[k],
        decreases logs.len() - i,
    {
        let log = logs[i];
        logs.set(
            i,
            Log {
                names: Names::Wanted,
                seated: false,
                started: log.durable,
                applied: log.durable,
                ending: false,
                lapsed: false,
                fenced: None,
                heard: false,
                asked: Position(0),
                flushing: false,
                ..log
            },
        );
        i += 1;
    }
    let result = Server {
        last: s.last,
        grants: s.grants,
        logs,
        floor: s.floor,
        recalled: alloc::vec::Vec::new(),
        waiters: alloc::vec::Vec::new(),
        cooled: alloc::vec::Vec::new(),
        stalls: alloc::vec::Vec::new(),
        rooms: s.rooms,
        // What a restart takes counts what was not saved.
        taken: Vec::new(),
        sleeping: alloc::vec::Vec::new(),
        grace: true,
        lease: s.lease,
    };
    assert forall|k: int| 0 <= k < result.logs@.len() implies sound(#[trigger] result.logs@[k])
        && !(result.logs@[k].started.0 > result.logs@[k].applied.0) by {}
    assert forall|a: int, b: int| 0 <= a < b < result.logs@.len() implies (
    #[trigger] result.logs@[a]).owner != (#[trigger] result.logs@[b]).owner by {
        assert(before[a].owner != before[b].owner);
    }
    result
}

}
