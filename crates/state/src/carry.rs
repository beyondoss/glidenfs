//! All of one export's state, as the server that takes over from a running one
//! takes it up: the same instance going on, so that no client finds anything
//! gone. It is taken where nothing runs or waits, so what requests hold and
//! queue for is not part of it.
//!
//! Every table is a list of its entries, filled into the new server's own
//! tables: an entry its limits do not hold refuses the whole of it.

use crate::Recovery;
use crate::bounded::{Bounded, Weigh};
use crate::files::{Flush, Node};
use crate::holding::{Grants, Held, Holding, Locked, Stored};
use crate::plan::ObjectKind;
use crate::recovery::Recovered;
use crate::reply::{Res, Status};
use crate::session::{Client, Record, Session, Slot};
use crate::state::{Limits, State};
use crate::types::{Caller, Channel, ClientId, Conn, SessionId, Types, User};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::Principal,
    courtesy::Standing,
    grace::Kind,
    range::Range,
    session_replay::{Identity, Phase},
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(remote = "Principal")]
enum PrincipalDef {
    Peer(u32),
}

/// A principal as it is carried.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Who(#[serde(with = "PrincipalDef")] Principal);

#[derive(Serialize, Deserialize)]
#[serde(remote = "Phase")]
enum PhaseDef {
    New,
    Retired,
    Running { serial: u32 },
    Done { serial: u32, replayable: bool },
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Standing")]
enum StandingDef {
    Active,
    Courtesy { since: u64 },
    Expired,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Kind")]
enum KindDef {
    Participant,
    Eligible,
}

#[derive(Serialize, Deserialize)]
struct Recorded(#[serde(with = "KindDef")] Kind);

#[derive(Serialize, Deserialize)]
#[serde(remote = "Range")]
struct RangeDef {
    lo: u64,
    hi: u64,
    write: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct CarriedBook {
    pub(crate) deadline: u64,
    pub(crate) latest: u64,
    /// The records not yet reclaimed, each under the place grace expires it
    /// by.
    pub(crate) pending: Vec<CarriedRecovered>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct CarriedRecovered {
    place: usize,
    owner: Vec<u8>,
    verifier: u64,
    #[serde(with = "KindDef")]
    kind: Kind,
    principal: Who,
}

impl CarriedRecovered {
    pub(crate) fn of(place: usize, record: &Recovered) -> Self {
        Self {
            place,
            owner: record.owner.clone(),
            verifier: record.verifier,
            kind: record.kind,
            principal: Who(record.principal.clone()),
        }
    }

    pub(crate) fn taken(self) -> (usize, Recovered) {
        let record = Recovered {
            owner: self.owner,
            verifier: self.verifier,
            kind: self.kind,
            principal: self.principal.0,
        };
        (self.place, record)
    }
}

#[derive(Serialize, Deserialize)]
struct CarriedClient {
    id: ClientId,
    by: Who,
    principal: Who,
    owner: Vec<u8>,
    verifier: u64,
    machine: Option<u64>,
    confirmed: bool,
    #[serde(with = "PhaseDef")]
    create: Phase,
    created: Option<Created>,
    renewed: u64,
    #[serde(with = "StandingDef")]
    standing: Standing,
    owner_holds: bool,
    record: Option<Recorded>,
    complete: bool,
}

/// What a CREATE_SESSION's one slot says again.
#[derive(Serialize, Deserialize)]
enum Created {
    Session {
        session: SessionId,
        fore: Channel,
        back: Channel,
        backchannel: bool,
    },
    Failed(Status),
}

#[derive(Serialize, Deserialize)]
struct CarriedCaller {
    principal: Who,
    user: Option<User>,
}

#[derive(Serialize, Deserialize)]
struct CarriedRecord<R> {
    len: usize,
    prefix: Vec<u8>,
    rest: u128,
    caller: CarriedCaller,
    reply: Option<R>,
}

#[derive(Serialize, Deserialize)]
struct CarriedSlot<R> {
    #[serde(with = "PhaseDef")]
    phase: Phase,
    record: Option<CarriedRecord<R>>,
}

#[derive(Serialize, Deserialize)]
struct CarriedSession<R, C> {
    id: SessionId,
    by: Who,
    client: ClientId,
    live: bool,
    slots: Vec<CarriedSlot<R>>,
    fore: Channel,
    back_channel: Channel,
    callback: C,
    conns: Vec<Conn>,
    back: Option<Conn>,
}

#[derive(Serialize, Deserialize)]
enum CarriedHeld {
    Open {
        access: u32,
        deny: u32,
        granted: ([bool; 3], [bool; 3]),
        fds: [Option<u32>; 2],
    },
    Lock {
        open: u64,
    },
    Revoked {
        under: Option<u64>,
    },
}

#[derive(Serialize, Deserialize)]
struct CarriedHolding<O> {
    other: u64,
    by: Who,
    client: ClientId,
    file: O,
    seq: u32,
    owner: Vec<u8>,
    held: CarriedHeld,
}

#[derive(Serialize, Deserialize)]
struct CarriedRange<O> {
    other: u64,
    by: Who,
    file: O,
    #[serde(with = "RangeDef")]
    range: Range,
}

#[derive(Serialize, Deserialize)]
struct CarriedNode<O> {
    object: O,
    by: Who,
    pin: u32,
    kind: ObjectKind,
    change: u64,
    before: Option<u64>,
    detached: bool,
    root: bool,
    used: u64,
    unnamed_at: u64,
    dirty: bool,
    taken: u64,
    flushing: Option<u64>,
    witness: Option<u32>,
}

/// One export's state between the two servers. `O` names an object, `R` is a
/// cached reply and `C` a callback channel's parameters. Descriptors are
/// numbers, which the servers pass beside it.
#[derive(Serialize, Deserialize)]
pub struct Carried<O, R, C> {
    /// The time it was taken, which the next server's time goes on from.
    pub time: u64,
    recovery: bool,
    seed: u64,
    issued: u64,
    uses: u64,
    unnamings: u64,
    witnesses: usize,
    failed: bool,
    /// The grace period, and whom it still waits for.
    book: CarriedBook,
    clients: Vec<CarriedClient>,
    sessions: Vec<CarriedSession<R, C>>,
    stateids: Vec<CarriedHolding<O>>,
    ranges: Vec<CarriedRange<O>>,
    nodes: Vec<CarriedNode<O>>,
    /// The buckets of what was given up that were ever written.
    floors: Vec<(usize, u64)>,
    unnamed: Vec<(usize, u64)>,
}

/// Each entry of `table` with who it is charged to.
fn entries<K: Copy + Ord, V: Weigh>(table: &Bounded<K, V>) -> impl Iterator<Item = (K, Who, &V)> {
    table
        .iter()
        .filter_map(|(key, value)| Some((key, Who(table.owner(key)?.clone()), value)))
}

impl<T: Types> State<T> {
    /// Everything, at time `now`, a grace period that runs included. `None`
    /// while anything runs or waits.
    /// `keep` numbers a descriptor, the same number for the same one.
    pub fn carry<C>(
        &self,
        now: u64,
        mut keep: impl FnMut(&T::Fd) -> u32,
        mut callback: impl FnMut(&T::Callback) -> C,
    ) -> Option<Carried<T::Object, T::Reply, C>> {
        let resting = self.requests.is_empty()
            && self.reserved.idle()
            && self
                .clients
                .iter()
                .all(|(_, c)| c.busy.is_none() && c.running == 0);
        if !resting {
            return None;
        }
        // None while the record of one that did not come back is being deleted.
        let book = self.book.carry()?;
        let clients = entries(&self.clients)
            .map(|(id, by, c)| carried_client(id, by, c))
            .collect();
        let sessions = entries(&self.sessions)
            .map(|(id, by, s)| carried_session(id, by, s, &mut callback))
            .collect();
        let stateids = entries(&self.states)
            .map(|(other, by, h)| carried_holding(other, by, h, &mut keep))
            .collect();
        let ranges = entries(&self.ranges)
            .map(|((other, _), by, l)| CarriedRange {
                other,
                by,
                file: l.file,
                range: l.range,
            })
            .collect();
        let nodes = entries(&self.nodes)
            .map(|(object, by, n)| carried_node(object, by, n, &mut keep))
            .collect();
        let (floors, unnamed) = self.forgotten.written();
        Some(Carried {
            time: now,
            recovery: self.book.enabled(),
            seed: self.seed,
            issued: self.issued,
            uses: self.uses,
            unnamings: self.unnamings,
            witnesses: self.witnesses,
            failed: self.failed,
            book,
            clients,
            sessions,
            stateids,
            ranges,
            nodes,
            floors,
            unnamed,
        })
    }

    /// The state `carried` was taken from. `give` is the descriptor `keep`
    /// gave that number. `None` when a descriptor is missing or a table of
    /// `limits` does not hold every entry: nothing of it is then served.
    pub fn take_up<C>(
        limits: Limits,
        carried: Carried<T::Object, T::Reply, C>,
        mut give: impl FnMut(u32) -> Option<T::Fd>,
        mut callback: impl FnMut(C) -> Option<T::Callback>,
    ) -> Option<Self> {
        let recovery = carried.recovery.then(|| Recovery {
            records: Vec::new(),
            deadline: carried.time,
        });
        let mut state = Self::new(limits, recovery, carried.seed);
        state.book.restore(carried.book)?;
        state.issued = carried.issued;
        state.uses = carried.uses;
        state.unnamings = carried.unnamings;
        state.witnesses = carried.witnesses;
        state.failed = carried.failed;
        state.forgotten.restore(&carried.floors, &carried.unnamed)?;
        for c in carried.clients {
            let (id, by, client) = taken_client(c);
            state.clients.insert(id, &by, client).ok()?;
        }
        for s in carried.sessions {
            let (id, by, session) = taken_session(s, &mut callback)?;
            state.sessions.insert(id, &by, session).ok()?;
        }
        for h in carried.stateids {
            let other = h.other;
            let (by, holding) = taken_holding(h, &mut give)?;
            let held = holding.held.clone();
            state.states.insert(other, &by, holding).ok()?;
            state.count(&held);
        }
        for r in carried.ranges {
            let locked = Locked {
                file: r.file,
                range: r.range,
            };
            state
                .ranges
                .insert((r.other, r.range.lo), &r.by.0, locked)
                .ok()?;
        }
        for n in carried.nodes {
            let (object, by, node) = taken_node(n, &mut give)?;
            state.idle.insert(node.used, object);
            state.nodes.insert(object, &by, node).ok()?;
        }
        Some(state)
    }
}

fn carried_client<T: Types>(id: ClientId, by: Who, c: &Client<T>) -> CarriedClient {
    let created = match c.created {
        Some(Res::Session {
            session,
            fore,
            back,
            backchannel,
        }) => Some(Created::Session {
            session,
            fore,
            back,
            backchannel,
        }),
        Some(Res::Failed(status)) => Some(Created::Failed(status)),
        _ => None,
    };
    CarriedClient {
        id,
        by,
        principal: Who(c.principal.clone()),
        owner: c.owner.clone(),
        verifier: c.verifier,
        machine: c.machine,
        confirmed: c.confirmed,
        create: c.create,
        created,
        renewed: c.renewed,
        standing: c.standing,
        owner_holds: c.owner_holds,
        record: c.record.map(Recorded),
        complete: c.complete,
    }
}

fn taken_client<T: Types>(c: CarriedClient) -> (ClientId, Principal, Client<T>) {
    let created = c.created.map(|created| match created {
        Created::Session {
            session,
            fore,
            back,
            backchannel,
        } => Res::Session {
            session,
            fore,
            back,
            backchannel,
        },
        Created::Failed(status) => Res::Failed(status),
    });
    let client = Client {
        owner: c.owner,
        verifier: c.verifier,
        principal: c.principal.0,
        machine: c.machine,
        confirmed: c.confirmed,
        create: c.create,
        created,
        renewed: c.renewed,
        standing: c.standing,
        busy: None,
        running: 0,
        owner_holds: c.owner_holds,
        record: c.record.map(|r| r.0),
        complete: c.complete,
    };
    (c.id, c.by.0, client)
}

fn carried_session<T: Types, C>(
    id: SessionId,
    by: Who,
    s: &Session<T>,
    callback: &mut impl FnMut(&T::Callback) -> C,
) -> CarriedSession<T::Reply, C> {
    let slots = s
        .slots
        .iter()
        .map(|slot| CarriedSlot {
            phase: slot.phase,
            record: slot.record.as_ref().map(|r| CarriedRecord {
                len: r.identity.len,
                prefix: r.identity.prefix.clone(),
                rest: r.identity.rest,
                caller: CarriedCaller {
                    principal: Who(r.caller.principal.clone()),
                    user: r.caller.user,
                },
                reply: r.reply.clone(),
            }),
        })
        .collect();
    CarriedSession {
        id,
        by,
        client: s.client,
        live: s.live,
        slots,
        fore: s.fore,
        back_channel: s.back_channel,
        callback: callback(&s.callback),
        conns: s.conns.clone(),
        back: s.back,
    }
}

fn taken_session<T: Types, C>(
    s: CarriedSession<T::Reply, C>,
    callback: &mut impl FnMut(C) -> Option<T::Callback>,
) -> Option<(SessionId, Principal, Session<T>)> {
    let slots = s
        .slots
        .into_iter()
        .map(|slot| Slot {
            phase: slot.phase,
            record: slot.record.map(|r| Record {
                identity: Identity {
                    len: r.len,
                    prefix: r.prefix,
                    rest: r.rest,
                },
                caller: Caller {
                    principal: r.caller.principal.0,
                    user: r.caller.user,
                },
                reply: r.reply,
            }),
        })
        .collect();
    let session = Session {
        client: s.client,
        live: s.live,
        slots,
        fore: s.fore,
        back_channel: s.back_channel,
        callback: callback(s.callback)?,
        conns: s.conns,
        back: s.back,
    };
    Some((s.id, s.by.0, session))
}

fn carried_holding<T: Types>(
    other: u64,
    by: Who,
    h: &Holding<T>,
    keep: &mut impl FnMut(&T::Fd) -> u32,
) -> CarriedHolding<T::Object> {
    let held = match &h.held {
        Held::Open { modes, grants, fds } => CarriedHeld::Open {
            access: modes.access,
            deny: modes.deny,
            granted: grants.parts(),
            fds: [
                fds[0].as_ref().map(&mut *keep),
                fds[1].as_ref().map(&mut *keep),
            ],
        },
        Held::Lock { open } => CarriedHeld::Lock { open: *open },
        Held::Revoked { under } => CarriedHeld::Revoked { under: *under },
    };
    CarriedHolding {
        other,
        by,
        client: h.client,
        file: h.file,
        seq: h.seq,
        owner: h.owner.clone(),
        held,
    }
}

/// The descriptor of each number there is; `None` when one is missing.
fn descriptor<F>(
    number: Option<u32>,
    give: &mut impl FnMut(u32) -> Option<F>,
) -> Option<Option<F>> {
    match number {
        Some(number) => give(number).map(Some),
        None => Some(None),
    }
}

fn taken_holding<T: Types>(
    h: CarriedHolding<T::Object>,
    give: &mut impl FnMut(u32) -> Option<T::Fd>,
) -> Option<(Principal, Holding<T>)> {
    let held = match h.held {
        CarriedHeld::Open {
            access,
            deny,
            granted,
            fds: [read, write],
        } => Held::Open {
            modes: Stored { access, deny },
            grants: Grants::of(granted.0, granted.1),
            fds: [descriptor(read, give)?, descriptor(write, give)?],
        },
        CarriedHeld::Lock { open } => Held::Lock { open },
        CarriedHeld::Revoked { under } => Held::Revoked { under },
    };
    let holding = Holding {
        client: h.client,
        file: h.file,
        seq: h.seq,
        owner: h.owner,
        held,
    };
    Some((h.by.0, holding))
}

fn carried_node<T: Types>(
    object: T::Object,
    by: Who,
    n: &Node<T>,
    keep: &mut impl FnMut(&T::Fd) -> u32,
) -> CarriedNode<T::Object> {
    CarriedNode {
        object,
        by,
        pin: keep(&n.pin),
        kind: n.kind,
        change: n.change,
        before: n.before,
        detached: n.detached,
        root: n.root,
        used: n.used,
        unnamed_at: n.unnamed_at,
        dirty: n.flush.dirty,
        taken: n.flush.taken,
        flushing: n.flush.flushing,
        witness: n.witness.as_ref().map(keep),
    }
}

fn taken_node<T: Types>(
    n: CarriedNode<T::Object>,
    give: &mut impl FnMut(u32) -> Option<T::Fd>,
) -> Option<(T::Object, Principal, Node<T>)> {
    let node = Node {
        pin: give(n.pin)?,
        kind: n.kind,
        change: n.change,
        before: n.before,
        detached: n.detached,
        root: n.root,
        used: n.used,
        unnamed_at: n.unnamed_at,
        flush: Flush {
            dirty: n.dirty,
            taken: n.taken,
            flushing: n.flushing,
        },
        witness: descriptor(n.witness, give)?,
    };
    Some((n.object, n.by.0, node))
}
