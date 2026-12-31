//! Small scenarios. Two directories (0, 1), names a (0) and b (1). At the start
//! d0/a is file 0 and d1/b is file 1, both durable. Client `c` has principal
//! `c`, client ID `100 + c` and session `200 + c`, and has sent
//! RECLAIM_COMPLETE unless the scenario says not; call `i` draws the random ID
//! `110 + i`. Setup's OPENs and LOCKs get stateid `other` 1, 2, ...

mod bugs;
mod clients;
mod files;
mod limits;
mod names;
mod owners;
mod recovery;
mod server;
mod sessions;
mod state;

use super::world::{Scenario, Spec, Witness, session_id};
use crate::ObjectKind;
use crate::model::disk::{D0, D1, F0, F1, ROOT};
use crate::model::wire::Op;
use crate::{ClientId, How, Limit, Limits, Locker, SessionId, Share, Stable, StateId};
use std::{boxed::Box, vec, vec::Vec};

const A: (u8, u8) = (D0, 0);
const B: (u8, u8) = (D1, 1);
const NEW: (u8, u8) = (D0, 1);
const PF0: Op = Op::PutFh { file: F0 };
const PF1: Op = Op::PutFh { file: F1 };
const READ: u32 = 1;
const WRITE: u32 = 2;
const BOTH: u32 = 3;

/// Operations live for the whole run.
fn ops(ops: &[Op]) -> &'static [Op] {
    Box::leak(ops.to_vec().into_boxed_slice())
}

fn call(client: u8, slot: u32, serial: u32, list: &[Op]) -> Spec {
    Spec {
        client,
        slot: Some((slot, serial)),
        cache: true,
        ops: ops(list),
        after: 0,
        epoch: 0,
        refused: false,
        user: None,
    }
}

fn bare(client: u8, op: Op) -> Spec {
    Spec {
        client,
        slot: None,
        cache: false,
        ops: ops(&[op]),
        after: 0,
        epoch: 0,
        refused: false,
        user: None,
    }
}

/// Sent with `user`'s AUTH_SYS credential.
fn by(user: u8, spec: Spec) -> Spec {
    Spec {
        user: Some(user),
        ..spec
    }
}

fn after(mask: u8, spec: Spec) -> Spec {
    Spec {
        after: mask,
        ..spec
    }
}

/// Sent once the server has restarted.
fn restarted(spec: Spec) -> Spec {
    Spec { epoch: 1, ..spec }
}

/// The stateid setup was given `n`th, whatever its seqid is now.
fn held(n: u64) -> StateId {
    StateId { seq: 0, other: n }
}

fn owner() -> Vec<u8> {
    vec![7]
}

fn open_as(at: (u8, u8), access: u32, deny: u32, create: bool) -> Op {
    Op::Open {
        dir: at.0,
        name: at.1,
        owner: owner(),
        share: Share { access, deny },
        how: if create {
            How::Unchecked
        } else {
            How::Existing
        },
        truncate: create,
    }
}

fn open(at: (u8, u8), access: u32, deny: u32) -> Op {
    open_as(at, access, deny, false)
}

fn create_truncate(at: (u8, u8), access: u32, deny: u32) -> Op {
    open_as(at, access, deny, true)
}

fn open_fh(access: u32, deny: u32) -> Op {
    Op::OpenFh {
        owner: owner(),
        share: Share { access, deny },
        reclaim: false,
        held: false,
    }
}

fn reclaim_open(access: u32, deny: u32) -> Op {
    Op::OpenFh {
        owner: owner(),
        share: Share { access, deny },
        reclaim: true,
        held: false,
    }
}

fn close(stateid: StateId) -> Op {
    Op::Close { stateid }
}

fn downgrade(stateid: StateId, access: u32, deny: u32) -> Op {
    Op::Downgrade {
        stateid,
        share: Share { access, deny },
    }
}

/// A write lock by a new lock-owner under the open `open`.
fn lock(open: StateId, offset: u64, length: u64) -> Op {
    Op::Lock {
        locker: Locker::New {
            open,
            owner: owner(),
        },
        offset,
        length,
        write: true,
        reclaim: false,
        held: false,
    }
}

fn lock_test(offset: u64, length: u64) -> Op {
    Op::LockTest {
        owner: vec![9],
        offset,
        length,
        write: true,
    }
}

fn unlock(stateid: StateId, offset: u64, length: u64) -> Op {
    Op::Unlock {
        stateid,
        offset,
        length,
    }
}

fn free(stateid: StateId) -> Op {
    Op::FreeStateid { stateid }
}

fn test_stateids(ids: &[StateId]) -> Op {
    Op::TestStateid {
        stateids: ids.to_vec(),
    }
}

fn read(stateid: StateId) -> Op {
    Op::Read { stateid }
}

/// An UNSTABLE WRITE under no open.
fn write() -> Op {
    write_as(StateId::ANONYMOUS)
}

fn write_as(stateid: StateId) -> Op {
    Op::Write {
        stateid,
        stable: Stable::Unstable,
    }
}

fn write_sync(stateid: StateId) -> Op {
    Op::Write {
        stateid,
        stable: Stable::FileSync,
    }
}

fn set_size(stateid: StateId) -> Op {
    Op::SetAttr {
        stateid,
        sets: crate::op::Sets::Size,
    }
}

fn rename(from: (u8, u8), to: (u8, u8)) -> Op {
    Op::Rename {
        from: from.0,
        name: from.1,
        to: to.0,
        newname: to.1,
    }
}

fn remove(at: (u8, u8)) -> Op {
    Op::Remove {
        dir: at.0,
        name: at.1,
    }
}

fn create(at: (u8, u8)) -> Op {
    create_kind(at, ObjectKind::Directory)
}

fn create_kind(at: (u8, u8), kind: ObjectKind) -> Op {
    Op::Create {
        dir: at.0,
        name: at.1,
        kind,
    }
}

fn exchange(client: u8, verifier: u64) -> Op {
    Op::ExchangeId {
        owner: vec![client],
        verifier,
        update: false,
        machine: None,
    }
}

fn create_session(client: ClientId) -> Op {
    Op::CreateSession {
        client,
        serial: 1,
        slots: 2,
        backchannel: false,
        bad_callback: false,
    }
}

fn destroy_session(client: u8) -> Op {
    Op::DestroySession {
        session: session_id(client),
    }
}

fn limit(count: usize, share: usize) -> Limit {
    Limit {
        count,
        bytes: 1 << 20,
        share,
    }
}

/// The server cannot answer it the first time.
fn too_big(spec: Spec) -> Spec {
    Spec {
        refused: true,
        ..spec
    }
}

fn base(
    name: &'static str,
    clients: u8,
    calls: Vec<Spec>,
    witnesses: &'static [Witness],
) -> Scenario {
    Scenario {
        name,
        clients,
        complete: true,
        recovery: None,
        backchannel: false,
        setup: Vec::new(),
        cold: &[],
        calls,
        errors: 2,
        crashes: 1,
        stops: 0,
        grants: &[],
        retries: 0,
        false_retries: 0,
        timeouts: 0,
        readers: 0,
        closes: 0,
        ticks: &[],
        window: u32::MAX,
        callbacks: 0,
        limits: Limits {
            clients: limit(6, 6),
            sessions: limit(6, 6),
            bare: 4,
            states: limit(8, 8),
            opens: 8,
            lock_states: 8,
            ranges_per_state: 8,
            ranges: limit(8, 8),
            handles: limit(16, 16),
            forgotten: 1,
            witnesses: 4,
            courtesy: 2,
            records: 6,
            lease: 10,
        },
        witnesses,
        watch: false,
        unrecorded: 0,
        ungranted: 0,
        recalls: 0,
        mode: None,
    }
}

pub fn all() -> Vec<Scenario> {
    let mut all = files::scenarios();
    all.extend(sessions::scenarios());
    all.extend(clients::scenarios());
    all.extend(state::scenarios());
    all.extend(recovery::scenarios());
    all.extend(bugs::scenarios());
    all.extend(server::scenarios());
    all.extend(names::scenarios());
    all.extend(limits::scenarios());
    all.extend(owners::scenarios());
    all
}
