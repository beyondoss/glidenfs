//! What a holder's own messages do: its log's position, what of it is
//! durable, giving a grant back, its lease, and what a restart leaves.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{Log, Out, Reply, Server, find_grant, find_log, renewed, settle};
use crate::ownership::LEASE_MS;

verus! {

pub(super) fn change(s: Server, owner: u64, number: u64, seq: u64) -> (result: (Server, Out))
    requires
        super::inv(s),
    ensures
        result.1.reply is Apply || result.1.reply is Position || result.1.reply is Stale,
        super::inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        !result.1.sync,
        !super::live(s, owner, number) ==> result.0 == s && result.1.reply == (Reply::Stale { number }),
        result.1.reply matches Reply::Apply { upto } ==> super::live(s, owner, number) && upto == seq
            && exists|i: int|
            0 <= i < s.logs@.len() && (#[trigger] s.logs@[i]).owner == owner && seq
                == s.logs@[i].applied + 1 && result.0.logs@ == s.logs@.update(
                i,
                Log { applied: seq, ..s.logs@[i] },
            ),
        !(result.1.reply is Apply) ==> result.0 == s,
{
    let stale = Out { reply: Reply::Stale { number }, sync: false };
    if find_grant(&s.grants, owner, number).is_none() {
        return (s, stale);
    }
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, stale);
    };
    let log = s.logs[i];
    if seq == 0 || seq - 1 != log.applied {
        return (s, Out { reply: Reply::Position { upto: log.applied }, sync: false });
    }
    let mut s = s;
    s.logs.set(i, Log { applied: seq, ..log });
    (s, Out { reply: Reply::Apply { upto: seq }, sync: false })
}

pub(super) fn sync(s: Server, owner: u64, number: u64) -> (result: (Server, Out))
    requires
        super::inv(s),
    ensures
        result.1.reply is Synced || result.1.reply is Stale,
        super::inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        !super::live(s, owner, number) ==> result.0 == s && result.1.reply == (Reply::Stale { number }),
        result.1.reply matches Reply::Synced { upto } ==> result.1.sync && exists|i: int|
            0 <= i < result.0.logs@.len() && (#[trigger] result.0.logs@[i]).owner == owner && upto
                == result.0.logs@[i].durable && upto == s.logs@[i].applied,
{
    let stale = Out { reply: Reply::Stale { number }, sync: false };
    if find_grant(&s.grants, owner, number).is_none() {
        return (s, stale);
    }
    let Some(i) = find_log(&s.logs, owner) else {
        return (s, stale);
    };
    let log = s.logs[i];
    let mut s = s;
    s.logs.set(i, Log { durable: log.applied, ..log });
    assert(s.logs@[i as int].owner == owner);
    (s, Out { reply: Reply::Synced { upto: log.applied }, sync: true })
}

pub(super) fn release(s: Server, owner: u64, number: u64) -> (result: (Server, Out))
    requires
        super::inv(s),
    ensures
        result.1.reply is Released,
        super::inv(result.0),
        result.0.last == s.last,
        super::kept(result.0.grants@, s.grants@),
        !super::live(result.0, owner, number),
{
    let out = Out { reply: Reply::Released { number }, sync: false };
    let mut s = s;
    assert(super::kept(s.grants@, s.grants@));
    match find_grant(&s.grants, owner, number) {
        None => (s, out),
        Some(i) => {
            let ghost before = s.grants@;
            proof {
                super::removal(before, i as int);
            }
            let _dropped = s.grants.remove(i);
            s = settle(s);
            assert(!super::live(s, owner, number)) by {
                assert forall|k: int| 0 <= k < s.grants@.len() implies (#[trigger] s.grants@[k]).number
                    != number by {
                    let x = if k < i { k } else { k + 1 };
                    assert(s.grants@[k] == before[x]);
                }
            }
            (s, out)
        },
    }
}

pub(super) fn renew(s: Server, owner: u64, number: u64, now: u64) -> (result: (Server, Out))
    requires
        super::inv(s),
    ensures
        result.1.reply is Renewed || result.1.reply is Stale,
        super::inv(result.0),
        result.0.last == s.last,
        result.0.grants == s.grants,
        !super::live(s, owner, number) ==> result.0 == s && result.1.reply == (Reply::Stale { number }),
{
    if find_grant(&s.grants, owner, number).is_none() {
        return (s, Out { reply: Reply::Stale { number }, sync: false });
    }
    let mut s = s;
    let ghost logs = s.logs@;
    assert(super::has_owner(s.grants@, owner));
    let (rows, _upto) = renewed(s.logs, owner, s.floor, now);
    s.logs = rows;
    assert forall|i: int| 0 <= i < s.logs@.len() implies super::has_owner(s.grants@, (#[trigger] s.logs@[i]).owner) by {
        if s.logs@[i].owner != owner {
            assert(super::has_owner(s.grants@, logs[i].owner));
        }
    }
    (s, Out { reply: Reply::Renewed { number }, sync: false })
}

/// After a restart nothing volatile is left, and every lease starts over.
pub(super) fn restart(s: Server, now: u64) -> (result: Server)
    requires
        super::inv(s),
    ensures
        super::inv(result),
        result.last == s.last,
        result.grants == s.grants,
        result.grace,
        result.logs@.len() == s.logs@.len(),
        forall|i: int|
            0 <= i < s.logs@.len() ==> (#[trigger] result.logs@[i]).applied == s.logs@[i].durable
                && result.logs@[i].durable == s.logs@[i].durable && result.logs@[i].owner
                == s.logs@[i].owner,
{
    let ghost before = s.logs@;
    let deadline = now.saturating_add(LEASE_MS);
    let mut logs = s.logs;
    let mut i: usize = 0;
    while i < logs.len()
        invariant
            i <= logs.len() == before.len(),
            forall|k: int|
                0 <= k < i ==> (#[trigger] logs@[k]).applied == before[k].durable && logs@[k].durable
                    == before[k].durable && logs@[k].owner == before[k].owner,
            forall|k: int| i <= k < logs@.len() ==> #[trigger] logs@[k] == before[k],
        decreases logs.len() - i,
    {
        let log = logs[i];
        logs.set(i, Log { applied: log.durable, deadline, ..log });
        i += 1;
    }
    Server {
        last: s.last,
        grants: s.grants,
        logs,
        floor: s.floor,
        recalled: Vec::new(),
        waiters: Vec::new(),
        cooled: Vec::new(),
        sleeping: Vec::new(),
        grace: true,
    }
}

}
