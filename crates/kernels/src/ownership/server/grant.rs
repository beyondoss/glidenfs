//! Giving a grant.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::lend::{lend, prefix};
#[cfg(verus_keep_ghost)]
use super::list::pushed;
use super::list::{find_log, listed, with};
use super::log::put;
use super::{Grant, Log, MAX_GRANTS, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{disjoint, has_owner, inv, live};
use crate::ownership::{Boot, GrantId, Millis, Node, OwnerId, Position, Principal};

verus! {

/// How many holders' unsent changes the volume has promised room for, not
/// counting `but`. The caller keeps this much from plain writers.
pub fn promised(grants: &Vec<Grant>, but: OwnerId) -> u64 {
    let mut owners: Vec<OwnerId> = Vec::new();
    let mut i: usize = 0;
    while i < grants.len()
        decreases grants.len() - i,
    {
        if grants[i].owner.0 != but.0 {
            owners = with(owners, grants[i].owner);
        }
        i += 1;
    }
    owners.len() as u64
}

pub(super) struct Ask {
    pub(super) owner: OwnerId,
    pub(super) principal: Principal,
    pub(super) boot: Boot,
    pub(super) chain: Node,
    pub(super) busy: Vec<Node>,
    pub(super) moving: Vec<Node>,
    pub(super) revoked: bool,
    pub(super) room: u64,
}

pub(super) fn grant(s: Server, ask: Ask, now: Millis) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last.0 >= s.last.0,
        result.1 is Refused || result.1 is Granted || result.1 is NotYours,
        !(result.1 is Granted) ==> result.0 == s,
        result.1 is Granted ==> !super::fenced(s.logs@, ask.owner),
        result.1 matches Reply::Granted { number, depth, .. } ==> number.0 > s.last.0
            && result.0.last == number && live(result.0, ask.owner, number) && !s.grace
            && !ask.revoked && !s.sleeping@.contains(ask.owner) && s.grants@.len() < MAX_GRANTS
            && 1 <= depth <= ask.chain@.len() && (forall|i: int|
            0 <= i < s.grants@.len() ==> !crate::ownership::overlapping(
                (#[trigger] s.grants@[i]).node@,
                ask.chain@.subrange(0, depth as int),
            )) && (forall|k: int|
            0 <= k < ask.moving@.len() ==> !crate::ownership::overlapping(
                (#[trigger] ask.moving@[k])@,
                ask.chain@.subrange(0, depth as int),
            )) && (forall|k: int| 0 <= k < ask.busy@.len() ==> (#[trigger] ask.busy@[k])@.len() > 0),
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
            return (s, Reply::Refused);
        }
    }
    if s.grace || s.last.0 == u64::MAX || s.grants.len() >= MAX_GRANTS || ask.revoked || listed(
        &s.sleeping,
        ask.owner,
    ) || promised(&s.grants, ask.owner) >= ask.room {
        return (s, Reply::Refused);
    }
    let Some(depth) = lend(&s, &ask.busy, &ask.moving, ask.owner, &ask.chain, now) else {
        return (s, Reply::Refused);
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
    let ghost before = s.grants@;
    let made = Grant { number, owner: ask.owner, node };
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
    (s, Reply::Granted { number, depth, upto })
}
}
