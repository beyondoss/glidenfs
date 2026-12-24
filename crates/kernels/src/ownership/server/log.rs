//! A holder's log here: what is told to run, what ran, what of it is durable,
//! and what ending an owner waits for.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::list::removal;
use super::list::{end_owner, find_grant, find_log, forget};
use super::tidy::settle;
use super::{Failure, Log, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{has_owner, inv, kept, live, owners_kept, positions, running, sound, unique};

verus! {

/// Replace row `i`, keeping whose it is.
fn put(s: Server, i: usize, log: Log) -> (result: Server)
    requires
        inv(s),
        i < s.logs@.len(),
        log.owner == s.logs@[i as int].owner,
        sound(log),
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
        result.grace == s.grace,
{
    let mut s = s;
    let ghost before = s.logs@;
    s.logs.set(i, log);
    assert(s.logs@ == before.update(i as int, log));
    assert forall|k: int| 0 <= k < s.logs@.len() implies sound(#[trigger] s.logs@[k]) && has_owner(
        s.grants@,
        s.logs@[k].owner,
    ) by {
        if k != i {
            assert(s.logs@[k] == before[k]);
        } else {
            assert(has_owner(s.grants@, before[k].owner));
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
fn row(s: &Server, owner: u64, number: u64) -> (found: Option<usize>)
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

pub(super) fn change(s: Server, owner: u64, boot: u64, number: u64, seq: u64) -> (result: (
    Server,
    Reply,
))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        !live(s, owner, number) ==> result.0 == s && result.1 == (Reply::Stale { number }),
        result.1 matches Reply::Apply { seq: told } ==> told == seq && live(s, owner, number)
            && (exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && seq
                == s.logs@[i].started + 1) && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner
                && result.0.logs@[i].boot == boot && result.0.logs@[i].started == seq
                && result.0.logs@[i].applied < seq,
        !(result.1 is Apply) ==> result.0 == s,
        !(result.1 is Synced || result.1 is Admit),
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
    if log.ending {
        return (s, stale);
    }
    // From a guest that has since booted again, or one not yet heard of.
    if boot != log.boot {
        return (s, Reply::Done);
    }
    if seq == 0 || seq - 1 != log.started {
        return (s, Reply::Position { upto: log.applied });
    }
    let s = put(s, i, Log { started: seq, ..log });
    assert(s.logs@[i as int].owner == owner);
    (s, Reply::Apply { seq })
}

/// Drop what an ending owner held once nothing is left to run or to make
/// durable.
fn ended(s: Server, i: usize) -> (result: (Server, Reply))
    requires
        inv(s),
        i < s.logs@.len(),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1 is Done || result.1 is Flush,
        forall|o: u64| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let log = s.logs[i];
    assert(kept(s.grants@, s.grants@));
    assert forall|o: u64| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started
                > s.logs@[k].applied;
    }
    if !log.ending || log.started > log.applied {
        return (s, Reply::Done);
    }
    if log.durable < log.applied {
        return (s, Reply::Flush { upto: log.applied });
    }
    let mut s = s;
    let ghost before = s;
    s.grants = end_owner(s.grants, log.owner);
    s = settle(s);
    assert forall|o: u64| running(before.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started > before.logs@[k].applied;
        // One row for each owner, and this one's is not running.
        assert(o != log.owner) by {
            if k < i {
                assert(before.logs@[k].owner != before.logs@[i as int].owner);
            } else if k > i {
                assert(before.logs@[i as int].owner != before.logs@[k].owner);
            }
        }
        let g = choose|g: int|
            0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == o;
    }
    (s, Reply::Done)
}

pub(super) fn finished(s: Server, owner: u64, seq: u64, errno: Option<u32>) -> (result: (
    Server,
    Reply,
))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        !(result.1 is Apply || result.1 is Synced || result.1 is Stale || result.1 is Admit),
        forall|o: u64| running(s.logs@, o) && o != owner ==> #[trigger] has_owner(result.0.grants@, o),
{
    assert(kept(s.grants@, s.grants@));
    assert forall|o: u64| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started
                > s.logs@[k].applied;
    }
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Reply::Done);
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    // In order, and only what was told to run.
    if seq == 0 || seq - 1 != log.applied || seq > log.started {
        return (s, Reply::Done);
    }
    let next = match errno {
        None => Log { applied: seq, ..log },
        // Nothing after it runs.
        Some(errno) => Log {
            started: log.applied,
            failed: Some(Failure { position: seq, errno }),
            ..log
        },
    };
    let ghost before = s;
    let s = put(s, i, next);
    // The row just written may still be running; then nothing is dropped.
    assert forall|o: u64| running(before.logs@, o) implies (#[trigger] running(s.logs@, o)) || (o
        == owner && next.started == next.applied) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started > before.logs@[k].applied;
        if k != i {
            assert(s.logs@[k] == before.logs@[k]);
        } else if next.started > next.applied {
            assert(s.logs@[k] == next);
        }
    }
    let ghost mid = s;
    let (after, reply) = ended(s, i);
    assert forall|o: u64| running(before.logs@, o) && o != owner implies #[trigger] has_owner(
        after.grants@,
        o,
    ) by {
        assert(running(mid.logs@, o));
    }
    let reply = match (reply, errno) {
        (Reply::Done, Some(errno)) => Reply::Failed { position: seq, errno },
        (other, _) => other,
    };
    (after, reply)
}

pub(super) fn sync(s: Server, owner: u64, number: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        result.0 == s,
        result.1 is Flush || result.1 is Failed || result.1 is Stale,
        !live(s, owner, number) ==> result.1 == (Reply::Stale { number }),
{
    let Some(i) = row(&s, owner, number) else {
        return (s, Reply::Stale { number });
    };
    let log = s.logs[i];
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    (s, Reply::Flush { upto: log.applied })
}

pub(super) fn sync_done(s: Server, owner: u64, upto: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1 is Synced || result.1 is Done || result.1 is Flush,
        result.1 matches Reply::Synced { upto: told } ==> exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner && told
                == result.0.logs@[i].durable,
        forall|o: u64| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    assert(kept(s.grants@, s.grants@));
    assert forall|o: u64| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started
                > s.logs@[k].applied;
    }
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Reply::Done);
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    // Never past what has run.
    let upto = if upto < log.applied { upto } else { log.applied };
    let durable = if log.durable < upto { upto } else { log.durable };
    let ghost before = s;
    let s = put(s, i, Log { durable, ..log });
    assert forall|o: u64| running(before.logs@, o) implies #[trigger] running(s.logs@, o) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started > before.logs@[k].applied;
        assert(s.logs@[k].owner == o && s.logs@[k].started > s.logs@[k].applied);
    }
    if log.ending {
        return ended(s, i);
    }
    assert(s.logs@[i as int].owner == owner);
    (s, Reply::Synced { upto: durable })
}

pub(super) fn release(s: Server, owner: u64, number: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        result.1 is Released || result.1 is Wait,
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1 is Released ==> !live(result.0, owner, number),
        forall|o: u64| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let out = Reply::Released { number };
    let mut s = s;
    assert(kept(s.grants@, s.grants@));
    assert forall|o: u64| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started
                > s.logs@[k].applied;
    }
    let Some(i) = find_grant(&s.grants, owner, number) else {
        return (s, out);
    };
    let row = find_log(&s.logs, owner);
    // The last grant stays while a change runs.
    if let Some(l) = row {
        let log = s.logs[l];
        if log.started > log.applied && !other_grant(&s, owner, i) {
            return (s, Reply::Wait);
        }
    }
    let ghost old_state = s;
    let ghost before = s.grants@;
    proof {
        removal(before, i as int);
    }
    let _dropped = s.grants.remove(i);
    assert forall|o: u64| running(old_state.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < old_state.logs@.len() && (#[trigger] old_state.logs@[k]).owner == o
                && old_state.logs@[k].started > old_state.logs@[k].applied;
        if o == owner {
            let l = row.unwrap() as int;
            assert(k == l) by {
                if k < l {
                    assert(old_state.logs@[k].owner != old_state.logs@[l].owner);
                } else if k > l {
                    assert(old_state.logs@[l].owner != old_state.logs@[k].owner);
                }
            }
            let g = choose|g: int|
                0 <= g < before.len() && g != i && (#[trigger] before[g]).owner == owner;
            let at = if g < i { g } else { g - 1 };
            assert(s.grants@[at] == before[g]);
        } else {
            let g = choose|g: int| 0 <= g < before.len() && (#[trigger] before[g]).owner == o;
            let at = if g < i { g } else { g - 1 };
            assert(s.grants@[at] == before[g]);
        }
    }
    s = settle(s);
    assert(!live(s, owner, number)) by {
        assert forall|k: int| 0 <= k < s.grants@.len() implies (#[trigger] s.grants@[k]).number
            != number by {
            let x = if k < i { k } else { k + 1 };
            assert(s.grants@[k] == before[x]);
            assert(before[i as int].number == number);
        }
    }
    (s, out)
}

/// Whether `owner` has a grant besides the one at `but`.
fn other_grant(s: &Server, owner: u64, but: usize) -> (result: bool)
    ensures
        result ==> exists|g: int|
            0 <= g < s.grants@.len() && g != but && (#[trigger] s.grants@[g]).owner == owner,
{
    let mut i: usize = 0;
    while i < s.grants.len()
        decreases s.grants.len() - i,
    {
        if i != but && s.grants[i].owner == owner {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn renew(s: Server, owner: u64, number: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        result.0 == s,
        result.1 is Renewed || result.1 is Failed || result.1 is Stale,
        !live(s, owner, number) ==> result.1 == (Reply::Stale { number }),
{
    let Some(i) = row(&s, owner, number) else {
        return (s, Reply::Stale { number });
    };
    let log = s.logs[i];
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    if log.ending {
        return (s, Reply::Stale { number });
    }
    (s, Reply::Renewed { number })
}

/// A new boot is taken only after the old one's last change has finished and
/// is durable, so the two never share a position.
pub(super) fn rejoin(s: Server, owner: u64, boot: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        result.1 is Rejoined || result.1 is Wait || result.1 is Flush || result.1 is Done
            || result.1 is Stale || result.1 is Failed,
{
    // Nothing is held: what it kept cannot be sent.
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, Reply::Stale { number: 0 });
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    // Late, from a boot older than the one already heard of.
    if boot < log.boot {
        return (s, Reply::Done);
    }
    if let Some(failure) = log.failed {
        return (s, Reply::Failed { position: failure.position, errno: failure.errno });
    }
    if log.ending {
        return (s, Reply::Stale { number: 0 });
    }
    if log.started > log.applied {
        return (s, Reply::Wait);
    }
    if log.durable < log.applied {
        return (s, Reply::Flush { upto: log.applied });
    }
    let s = put(s, i, Log { boot, ..log });
    (s, Reply::Rejoined { boot, upto: log.applied })
}

pub(super) fn lease_ended(s: Server, owner: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last == s.last,
        kept(result.0.grants@, s.grants@),
        result.1 is Done || result.1 is Flush,
        forall|o: u64| running(s.logs@, o) ==> #[trigger] has_owner(result.0.grants@, o),
{
    let mut s = s;
    assert forall|o: u64| running(s.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
        let k = choose|k: int|
            0 <= k < s.logs@.len() && (#[trigger] s.logs@[k]).owner == o && s.logs@[k].started
                > s.logs@[k].applied;
    }
    s.waiters = forget(s.waiters, owner);
    let Some(i) = find_log(&s.logs, owner) else {
        let mut s = s;
        let ghost before = s;
        assert(kept(s.grants@, s.grants@));
        s.grants = end_owner(s.grants, owner);
        s = settle(s);
        assert forall|o: u64| running(before.logs@, o) implies #[trigger] has_owner(s.grants@, o) by {
            let k = choose|k: int|
                0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                    && before.logs@[k].started > before.logs@[k].applied;
            assert(o != owner);
            let g = choose|g: int|
                0 <= g < before.grants@.len() && (#[trigger] before.grants@[g]).owner == o;
        }
        return (s, Reply::Done);
    };
    let log = s.logs[i];
    assert(sound(s.logs@[i as int]));
    let ghost before = s;
    let s = put(s, i, Log { ending: true, ..log });
    assert forall|o: u64| running(before.logs@, o) implies #[trigger] running(s.logs@, o) by {
        let k = choose|k: int|
            0 <= k < before.logs@.len() && (#[trigger] before.logs@[k]).owner == o
                && before.logs@[k].started > before.logs@[k].applied;
        assert(s.logs@[k].owner == o && s.logs@[k].started > s.logs@[k].applied);
    }
    ended(s, i)
}

/// After a restart nothing volatile is left: what ran and was not made durable
/// is as if it had not.
pub(super) fn restart(s: Server) -> (result: Server)
    requires
        inv(s),
    ensures
        inv(result),
        result.last == s.last,
        result.grants == s.grants,
        result.grace,
        result.logs@.len() == s.logs@.len(),
        forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] result.logs@[i]).started == s.logs@[i].durable
                && result.logs@[i].applied == s.logs@[i].durable && result.logs@[i].durable
                == s.logs@[i].durable && result.logs@[i].owner == s.logs@[i].owner,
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
                    == before[k].owner,
            forall|k: int| i <= k < logs@.len() ==> #[trigger] logs@[k] == before[k],
        decreases logs.len() - i,
    {
        let log = logs[i];
        logs.set(
            i,
            Log { started: log.durable, applied: log.durable, ending: false, ..log },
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
        sleeping: alloc::vec::Vec::new(),
        grace: true,
    };
    assert forall|k: int| 0 <= k < result.logs@.len() implies sound(#[trigger] result.logs@[k])
        && has_owner(result.grants@, result.logs@[k].owner) by {
        assert(has_owner(s.grants@, before[k].owner));
    }
    assert forall|a: int, b: int| 0 <= a < b < result.logs@.len() implies (
    #[trigger] result.logs@[a]).owner != (#[trigger] result.logs@[b]).owner by {
        assert(before[a].owner != before[b].owner);
    }
    result
}

}
