//! Giving a grant.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::list::pushed;
use super::list::{find_log, listed, with};
use super::{Grant, Log, MAX_GRANTS, Reply, Server};
#[cfg(verus_keep_ghost)]
use super::{disjoint, has_owner, inv, kept, live, owners_kept};
use crate::ownership::{Node, is_covered, overlaps};

verus! {

/// Whether any grant is on a node at, above or below `node`.
fn taken(grants: &Vec<Grant>, node: &Node) -> (result: bool)
    ensures
        !result ==> forall|i: int|
            0 <= i < grants@.len() ==> !crate::ownership::overlapping((#[trigger] grants@[i]).node@, node@),
{
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            forall|k: int| 0 <= k < i ==> !crate::ownership::overlapping((#[trigger] grants@[k]).node@, node@),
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

pub(super) struct Ask {
    pub(super) owner: u64,
    pub(super) boot: u64,
    pub(super) node: Node,
    pub(super) busy: Vec<Node>,
    pub(super) revoked: bool,
    pub(super) room: u64,
}

pub(super) fn grant(s: Server, ask: Ask, now: u64) -> (result: (Server, Reply))
    requires
        inv(s),
    ensures
        inv(result.0),
        result.0.last >= s.last,
        owners_kept(result.0.grants@, s.grants@),
        result.1 is Refused || result.1 is Granted,
        result.1 is Refused ==> result.0 == s,
        result.1 matches Reply::Granted { number, .. } ==> number > s.last && result.0.last
            == number && live(result.0, ask.owner, number) && !s.grace && !ask.revoked
            && !s.sleeping@.contains(ask.owner) && s.grants@.len() < MAX_GRANTS && (forall|i: int|
            0 <= i < s.grants@.len() ==> !crate::ownership::overlapping(
                (#[trigger] s.grants@[i]).node@,
                ask.node@,
            )),
        forall|i: int|
            0 <= i < result.0.grants@.len() ==> s.grants@.contains(
                #[trigger] result.0.grants@[i],
            ) || result.0.grants@[i].number > s.last,
{
    assert(owners_kept(s.grants@, s.grants@));
    assert(kept(s.grants@, s.grants@));
    let row = find_log(&s.logs, ask.owner);
    // A log that takes nothing more, or another boot's, is not granted on.
    if let Some(i) = row {
        let log = s.logs[i];
        if log.failed.is_some() || log.ending || log.boot != ask.boot {
            return (s, Reply::Refused);
        }
    }
    if s.grace || s.last == u64::MAX || s.grants.len() >= MAX_GRANTS || ask.revoked || listed(
        &s.sleeping,
        ask.owner,
    ) || taken(&s.grants, &ask.node) || in_use(&ask.node, &ask.busy) || contended(
        &s,
        &ask.node,
        now,
    ) || promised(&s.grants, ask.owner) >= ask.room {
        return (s, Reply::Refused);
    }
    let mut s = s;
    let number = s.last + 1;
    s.last = number;
    let ghost before = s.grants@;
    let made = Grant { number, owner: ask.owner, node: ask.node };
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
    ) || s.grants@[i].number > number - 1 by {
        if i < before.len() {
            assert(s.grants@[i] == before[i]);
        }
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
                    boot: ask.boot,
                    started: floor,
                    applied: floor,
                    durable: floor,
                    failed: None,
                    ending: false,
                },
            );
            assert forall|k: int| 0 <= k < logs.len() implies #[trigger] s.logs@[k] == logs[k] by {}
            floor
        },
    };
    (s, Reply::Granted { number, upto })
}
}
