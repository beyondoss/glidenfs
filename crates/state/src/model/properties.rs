//! What must hold in every world, and what only a single step can show.

use super::disk::{ROOT, STAGED};
use super::server::{Cont, Conts, Event, Out};
use super::wire::M;
use super::wire::{Op, Res};
use super::world::{Action, Content, Scenario, Witness, World, bit, client_id, index_of};
use crate::holding::Held;
use crate::plan::Work;
use crate::session::Stage;
use crate::{ClientId, Key, SessionId};
use glidenfs_kernels::{
    admission::Principal, courtesy::Standing, grace::Kind, range::conflicts, session_replay::Phase,
};
use stateright::{Model, Property};
use std::vec::Vec;

macro_rules! broken {
    ($($bit:ident = $value:expr, $name:literal;)*) => {
        $(pub const $bit: u64 = 1 << $value;)*
        const BROKEN: &[u64] = &[$($bit),*];
        fn name_of(bit: u64) -> &'static str {
            match bit { $($bit => $name,)* _ => "unknown" }
        }
    };
}
broken! {
    TWICE = 0, "one reply per request";
    DISAGREE = 1, "reply and disk agree, or undo, or fenced";
    NOT_DURABLE = 2, "success only when durable";
    AFTER_FAILED_FLUSH = 3, "no success after a failed flush";
    LOST_UNRECORDED = 4, "no state lost without a record";
    DENY_IGNORED = 5, "deny modes respected on disk";
    SAW_UNDONE = 6, "nothing undone was ever seen";
    FD_IN_USE = 7, "no descriptor closed in use";
    RAN_TWICE = 8, "an effect runs once";
    FALSE_ACCEPTED = 9, "a false retry never gets the cached reply";
    DESTROYED_BUSY = 10, "no session destroyed under a request";
    OTHERS_SHED = 11, "a live record never makes room for another principal";
    SHED_IN_USE = 12, "a live record with a session or state is never shed";
    HELD_IS_BAD = 13, "a held stateid is never BAD_STATEID";
    REVOKED_LIVE = 14, "only a lapsed client loses state";
    ENDLESS_DELAY = 15, "DELAY only while something is under way";
    TOLD_BUSY = 16, "a destroy straight after a reply is not told to wait";
    REFUSED_FOR_THE_DEAD = 17, "the dead make no one else be refused";
    GRANT_IN_GRACE = 18, "no new state during grace";
    STALE_RECLAIM = 19, "no reclaim after a recorded loss";
    REVOKED_HAS_FILE = 20, "what is revoked has no file";
    PAST_WINDOW = 21, "nothing new runs above the granted slot window";
    REVIVED = 22, "a callback reply renews no lapsed client";
    MISNAMED = 23, "a record write names its client";
    OFFER_FORGOTTEN = 24, "a refused CREATE_SESSION stays refused";
    REAP_WRONG = 25, "an open object keeps its handle, an unlinked one leaves with its last open";
    UNCLAIMED = 26, "an effect changes only what its operation claimed";
    GRACE_IO = 27, "nothing a reclaim could forbid succeeds in grace";
    STALE_CHANGE = 28, "changed contents change the change value";
    FD_MISUSE = 29, "no descriptor closed twice";
    FD_LEAK = 30, "every descriptor has an owner";
    LEFTOVER = 31, "no private name outlives its request";
    CHANGE_BACK = 32, "a change value never goes back";
    TOOK_UNRECORDED = 33, "nothing is taken for a client not yet on record";
    STALE_OF_ANOTHER = 34, "only a stateid of the right type and file is old";
    RECORDS_FIRST = 35, "a grant that writes its record said it would";
    UNBOUND = 36, "a CREATE_SESSION's connection is the session's";
    SPUN = 37, "every step ends";
    BEFORE_OBSERVED = 38, "a change's before is the value its directory had when it ran";
    WITHDRAWN = 39, "a withdrawal takes only a waiting request and leaves nothing of it";
    FORBIDDEN_IO = 40, "only a permitted user moves bytes";
    STALE_LOADED = 41, "a saved state is loaded only if nothing was served since";
    POLICY_LOADED = 42, "a saved state is loaded only under its own policy";
    NOT_RESUMED = 43, "a resumed client connects with the client ID it has";
    REUSED_OTHER = 44, "a stateid's other is given out once";
    RESUMED_OTHERWISE = 45, "what was held is held after a resume, or revoked for cause";
}

/// What has to be read before a step to judge it.
pub struct Before {
    sessions: Vec<SessionId>,
    clients: Vec<(ClientId, Principal, Standing, bool, bool, Vec<u8>)>,
    /// The clients that held an open or a lock.
    holding: Vec<ClientId>,
    revoked: usize,
    failed: bool,
    exchange: Option<(Principal, Vec<u8>)>,
    /// Every object: whether it is resident, and its change value.
    values: Vec<(u8, bool, u64)>,
    records_first: Vec<ClientId>,
}

/// Files with an open.
fn open_files(w: &World) -> Vec<u8> {
    w.state
        .states
        .iter()
        .filter(|(_, h)| matches!(h.held, Held::Open { .. }))
        .map(|(_, h)| h.file)
        .collect()
}

/// Every object of the disk: whether it is resident, and its value.
fn values(w: &World) -> Vec<(u8, bool, u64)> {
    w.disk
        .inodes
        .keys()
        .map(|&o| (o, w.state.nodes.get(o).is_some(), w.state.change_of(o)))
        .collect()
}

fn revoked(w: &World) -> Vec<(u64, ClientId)> {
    w.state
        .states
        .iter()
        .filter(|(_, h)| matches!(h.held, Held::Revoked { .. }))
        .map(|(id, h)| (id, h.client))
        .collect()
}

impl Before {
    pub fn of(w: &World, event: &Event) -> Self {
        let exchange = match event {
            Event::Call(call) => match call.ops.first() {
                Some(Op::ExchangeId { owner, .. }) => {
                    Some((call.caller.principal.clone(), owner.clone()))
                }
                _ => None,
            },
            _ => None,
        };
        Self {
            records_first: w
                .state
                .clients
                .iter()
                .map(|(id, _)| id)
                .filter(|id| w.state.records_first(w.now, *id))
                .collect(),
            values: values(w),
            sessions: w.state.sessions.iter().map(|(id, _)| id).collect(),
            clients: w
                .state
                .clients
                .iter()
                .map(|(id, c)| {
                    let used = w.state.sessions.iter().any(|(_, s)| s.client == id)
                        || w.state.has_state(id);
                    let lapsed = w.state.lapsed(c, w.now);
                    (
                        id,
                        c.principal.clone(),
                        c.standing,
                        lapsed,
                        used,
                        c.owner.clone(),
                    )
                })
                .collect(),
            holding: w
                .state
                .clients
                .iter()
                .map(|(id, _)| id)
                .filter(|id| w.state.has_state(*id))
                .collect(),
            revoked: revoked(w).len(),
            failed: w.state.failed,
            exchange,
        }
    }
}

/// A record that makes a client eligible was announced, and nothing is taken
/// in the step that only asks for it.
fn check_records(w: &mut World, before: &Before, out: &Out) {
    let eligible = out.plans.iter().filter_map(|p| match p.work {
        Work::Record {
            client,
            kind: Some(Kind::Eligible),
            ..
        } => Some(client),
        _ => None,
    });
    // RECLAIM_COMPLETE writes it too: for a client that reclaimed, then lost
    // its record at the deadline.
    let completing = |client| {
        w.conts.iter().any(|(key, cont)| {
            matches!(cont.ops.get(cont.at()), Some(Op::ReclaimComplete))
                && matches!(key, Key::Slot(id, _)
                    if w.state.sessions.get(*id).is_some_and(|s| s.client == client))
        })
    };
    let eligible: Vec<ClientId> = eligible.filter(|c| !completing(*c)).collect();
    for client in eligible {
        if !before.records_first.contains(&client) {
            w.broke |= RECORDS_FIRST;
        }
        if revoked(w).len() > before.revoked
            || before
                .holding
                .iter()
                .any(|c| w.state.clients.get(*c).is_none())
        {
            w.broke |= TOOK_UNRECORDED;
        }
    }
}

/// A record leaves the disk with state behind it only for a lapsed client.
fn check_ended(w: &mut World, before: &Before, out: &Out) {
    let ended = out.plans.iter().filter_map(|p| match p.work {
        Work::Record {
            client, kind: None, ..
        } => Some(client),
        _ => None,
    });
    for client in ended.filter(|c| before.holding.contains(c)) {
        w.witness(Witness::Revoked);
        // `.3`: lapsed before the step.
        if before.clients.iter().any(|c| c.0 == client && !c.3) {
            w.broke |= REVOKED_LIVE;
        }
    }
}

/// §2.10.3.1: the connection that carried CREATE_SESSION is associated with
/// the session, a retransmission's too.
/// §10.8.1: `change_info4.before` is the value a client can hold, the one its
/// directory had when the change was issued, not one handed to a read that ran
/// beside it. `mut_before_observed`.
fn check_before(w: &mut World, out: &Out) {
    if out.plans.iter().any(|p| {
        matches!(
            p.work,
            Work::Build { .. }
                | Work::Publish { .. }
                | Work::Link { .. }
                | Work::Remove { .. }
                | Work::Rename { .. }
        )
    }) {
        let now = values(w);
        w.issued_from
            .extend(now.into_iter().map(|(_, _, value)| value));
    }
    for res in out.answers.iter().flat_map(|a| &a.reply.results) {
        let changes = match res {
            Res::Changed { dir, .. } | Res::Opened { dir, .. } => [Some(*dir), None],
            Res::Renamed { from, to } => [Some(*from), Some(*to)],
            _ => [None, None],
        };
        let observed = |c: crate::Change| c.before != c.after && !w.issued_from.contains(&c.before);
        if changes.into_iter().flatten().any(observed) {
            w.broke |= BEFORE_OBSERVED;
        }
    }
}

fn check_bindings(w: &mut World, out: &Out) {
    for answer in &out.answers {
        for res in &answer.reply.results {
            if let Res::Session { session, .. } = res
                && w.state
                    .sessions
                    .get(*session)
                    .is_some_and(|s| !s.bound(answer.conn))
            {
                w.broke |= UNBOUND;
            }
        }
    }
}

impl Scenario {
    pub fn check_step(&self, w: &mut World, before: &Before, out: &Out) {
        if w.state.failed && !before.failed {
            w.witness(Witness::Fenced);
        }
        // A request still running on a session that went, other than its own.
        for id in &before.sessions {
            let gone = w.state.sessions.get(*id).is_none();
            let used = w.state.requests.iter().any(|(k, _)| {
                matches!(k, Key::Slot(s, _) if s == *id) && !destroyed_own(&w.conts, k)
            });
            if gone && used {
                w.broke |= DESTROYED_BUSY;
            }
        }
        self.check_shed(w, before, out);
        if w.state.spun {
            w.broke |= SPUN;
        }
        check_records(w, before, out);
        // Why a loss need not be acknowledged before a client may reclaim.
        if revoked(w).iter().any(|(id, _)| {
            w.state
                .states
                .get(*id)
                .is_some_and(|h| w.disk.links(h.file) > 0)
        }) {
            w.broke |= REVOKED_HAS_FILE;
        }
        check_before(w, out);
        for (object, value, content) in out.read.clone() {
            self.reported(w, object, value, content);
        }
        for cont in w.conts.values() {
            match cont.reading {
                Some((_, true)) => w.reached |= 1 << Witness::ReadBusy as u32,
                Some((_, false)) => w.reached |= 1 << Witness::ReadStill as u32,
                None => {}
            }
        }
        check_bindings(w, out);
        check_ended(w, before, out);
        self.check_values(w, before);
        // An open's file stays; what has no name and no open does not.
        let open = open_files(w);
        if open.iter().any(|f| w.state.nodes.get(*f).is_none()) {
            w.broke |= REAP_WRONG;
        }
    }

    /// An object that did not go never reports an earlier change value, however
    /// it left the table or came back. One that stays out may report a later
    /// one, for what another in its bucket had.
    fn check_values(&self, w: &mut World, before: &Before) {
        for &(object, was_resident, value) in &before.values {
            let resident = w.state.nodes.get(object).is_some();
            if was_resident && !resident && w.disk.links(object) == 0 {
                w.witness(Witness::Reaped);
            }
            if w.disk.links(object) == 0 {
                continue;
            }
            let now = w.state.change_of(object);
            if now < value {
                w.broke |= CHANGE_BACK;
            }
            match (was_resident, resident) {
                (false, true) => w.witness(Witness::Returned),
                (true, false) => w.witness(Witness::Evicted),
                (false, false) if now > value => w.witness(Witness::Shared),
                _ => {}
            }
        }
    }

    /// What an EXCHANGE_ID made room with, deleted at once or through the
    /// disk. A record it replaces is its own owner's and is not making room.
    fn check_shed(&self, w: &mut World, before: &Before, out: &Out) {
        let Some((who, owner)) = &before.exchange else {
            return;
        };
        for (id, principal, _, lapsed, used, theirs) in &before.clients {
            let forgotten = out.plans.iter().any(|p| {
                matches!(&p.work,
                    Work::Record { client, kind: None, .. } if client == id)
            });
            if theirs != owner && (w.state.clients.get(*id).is_none() || forgotten) {
                w.witness(Witness::Shed);
                if principal != who && !lapsed {
                    w.broke |= OTHERS_SHED;
                }
                if *used && !lapsed {
                    w.broke |= SHED_IN_USE;
                }
            }
        }
    }

    /// Rules that hold once nothing is under way.
    fn settled(&self, w: &mut World) {
        let detached: Vec<u8> = w
            .state
            .nodes
            .iter()
            .filter(|(_, n)| n.detached)
            .map(|(o, _)| o)
            .collect();
        let open = open_files(w);
        // No handle outlives its object's last name and last open.
        let gone = |o: u8| o != ROOT && w.disk.links(o) == 0;
        let stale = w
            .state
            .nodes
            .iter()
            .any(|(o, _)| gone(o) && !open.contains(&o));
        if stale && !w.state.failed || detached.iter().any(|o| !open.contains(o)) {
            w.broke |= REAP_WRONG;
        }
        let owned: Vec<u8> = w
            .state
            .nodes
            .iter()
            .flat_map(|(_, n)| [Some(n.pin), n.witness])
            .chain(w.state.states.iter().flat_map(|(_, h)| match h.held {
                Held::Open { fds, .. } => fds,
                _ => [None, None],
            }))
            .flatten()
            .collect();
        if w.disk.fds.keys().any(|fd| !owned.contains(fd)) {
            w.broke |= FD_LEAK;
        }
        if owned.iter().any(|fd| !w.disk.fds.contains_key(fd)) {
            w.broke |= FD_MISUSE;
        }
        if w.state.failed {
            return;
        }
        if !w.orphaned && w.disk.live.keys().any(|(_, name)| *name >= STAGED) {
            w.broke |= LEFTOVER;
        }
        if !self.watch {
            return;
        }
        let objects: Vec<u8> = values(w)
            .into_iter()
            .map(|(o, ..)| o)
            .filter(|o| w.disk.links(*o) > 0)
            .collect();
        for object in objects {
            let value = w.state.change_of(object);
            let content = w.disk.content(object);
            self.reported(w, object, value, content);
        }
    }

    /// §5.8.1.4: two states of an object do not report one value.
    pub fn reported(&self, w: &mut World, object: u8, value: u64, content: Content) {
        if !self.watch {
            return;
        }
        if *w
            .observed
            .entry((object, value))
            .or_insert_with(|| content.clone())
            != content
        {
            w.broke |= STALE_CHANGE;
        }
    }

    /// Rules that read the whole world after an action.
    pub fn observe(&self, w: &mut World) {
        if w.pending.is_empty() && w.conts.is_empty() {
            self.settled(w);
        }
        for client in 0..self.clients {
            let id = super::world::client_id(client);
            let gone = w.state.clients.get(id).is_none() && w.disk.confirmed & bit(client) == 0;
            if gone && w.now > 0 && !w.lost(client) && w.disk.replaced & bit(client) == 0 {
                w.witness(Witness::Lapsed);
            }
        }
        // A client told it holds a stateid still holds it, unless its loss or
        // its own reboot is on disk. Without recovery there is no disk to
        // tell, and a revoked stateid stays.
        let recovery = self.recovery.is_some();
        let lost = w.told.iter().any(|t| {
            // With recovery, a record that cannot reclaim is record enough.
            let recorded = w.lost(t.client)
                || w.disk.replaced & bit(t.client) != 0
                || recovery && w.disk.records[usize::from(t.client)] != Some(Kind::Eligible);
            match w.state.states.get(t.id) {
                // Nothing can reclaim a file that is gone.
                Some(h) if matches!(h.held, Held::Revoked { .. }) => {
                    recovery && !recorded && w.disk.links(h.file) > 0
                }
                Some(_) => false,
                None => !recorded,
            }
        });
        if lost {
            w.broke |= LOST_UNRECORDED;
        }
    }
}

/// No two live grants that exclude each other, in the table.
fn compatible(w: &World) -> bool {
    let live: Vec<_> = w.state.states.iter().collect();
    live.iter().all(|(a, x)| {
        live.iter().all(|(b, y)| {
            if a == b || x.file != y.file || (x.client, &x.owner) == (y.client, &y.owner) {
                return true;
            }
            match (x.held.clone(), y.held.clone()) {
                (Held::Open { modes: m, .. }, Held::Open { modes: n, .. }) => {
                    m.access & n.deny == 0
                }
                (Held::Lock { .. }, Held::Lock { .. }) => w
                    .state
                    .ranges_of(*a)
                    .all(|r| w.state.ranges_of(*b).all(|s| !conflicts(r, s))),
                _ => true,
            }
        })
    }) && live.iter().all(|(_, x)| match x.held {
        Held::Lock { open } => matches!(
            w.state.states.get(open).map(|h| h.held.clone()),
            Some(Held::Open { .. })
        ),
        _ => true,
    })
}

fn always(name: &'static str, holds: fn(&Scenario, &World) -> bool) -> Property<Scenario> {
    Property::always(name, holds)
}

/// One property per bit of `broke`; a `fn` pointer cannot capture it.
fn broken_properties() -> impl Iterator<Item = Property<Scenario>> {
    macro_rules! table {
        ($($n:literal)*) => {
            [$((|_: &Scenario, w: &World| w.broke & (1 << $n) == 0) as fn(&Scenario, &World) -> bool),*]
        };
    }
    // The length is checked: a new bit without its property does not compile.
    let holds: [fn(&Scenario, &World) -> bool; BROKEN.len()] = table!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
            32 33 34 35 36 37 38 39 40 41 42
            43 44 45);
    BROKEN
        .iter()
        .zip(holds)
        .map(|(bit, holds)| always(name_of(*bit), holds))
}

impl Model for Scenario {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        std::vec![self.seed()]
    }

    fn actions(&self, w: &World, actions: &mut Vec<Action>) {
        self.actions_of(w, actions);
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        self.transition(last, action)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut properties: Vec<Property<Self>> = broken_properties().collect();
        properties.extend([
            always("no conflicting reservations, opens or locks", |_, w| {
                w.state.reserved.consistent() && compatible(w)
            }),
            always("tables inside their limits, indexes in step", |_, w| {
                let s = &w.state;
                s.clients.within()
                    && s.sessions.within()
                    && s.requests.within()
                    && s.states.within()
                    && s.ranges.within()
                    && s.nodes.within()
            }),
            always("a range has its lock stateid", |_, w| {
                w.state.ranges.iter().all(|((id, _), _)| {
                    matches!(
                        w.state.states.get(id).map(|h| h.held.clone()),
                        Some(Held::Lock { .. })
                    )
                })
            }),
            always("a running slot has its request", |_, w| {
                w.state.sessions.iter().all(|(id, s)| {
                    s.slots.iter().zip(0..).all(|(slot, n)| {
                        !matches!(slot.phase, Phase::Running { .. })
                            || w.state.requests.get(Key::Slot(id, n)).is_some()
                    })
                })
            }),
            always("a request keeps its client and session", |_, w| {
                w.state.requests.iter().all(|(key, req)| {
                    let session = match key {
                        Key::Slot(..) if destroyed_own(&w.conts, key) => true,
                        Key::Slot(id, _) => w.state.sessions.get(id).is_some(),
                        Key::Bare(_) => true,
                    };
                    session && req.pinned.is_none_or(|c| w.state.clients.get(c).is_some())
                })
            }),
            always("a lease is pinned once per request", |_, w| {
                w.state.clients.iter().all(|(id, c)| {
                    let n = w
                        .state
                        .requests
                        .iter()
                        .filter(|(_, r)| r.pinned == Some(id))
                        .count();
                    n == c.running as usize
                })
            }),
            always(
                "a witness speaks for unflushed writes, inside its limit",
                |_, w| {
                    let held: Vec<_> = w
                        .state
                        .nodes
                        .iter()
                        .filter(|(_, n)| n.witness.is_some())
                        .collect();
                    let opening = w
                        .state
                        .requests
                        .iter()
                        .filter(|(_, r)| matches!(r.stage, Stage::Writing { opens: true, .. }))
                        .count();
                    held.iter().all(|(_, n)| n.flush.dirty)
                        && held.len() + opening <= w.state.witnesses
                        && w.state.witnesses <= w.state.limits.witnesses
                },
            ),
            // With plans finishing, a request left when none is running waits
            // for ever.
            always("no orphaned waiter", |_, w| {
                !w.pending.is_empty()
                    || w.conts.values().any(Cont::ready)
                    || w.state.requests.iter().next().is_none() && w.state.reserved.idle()
            }),
        ]);
        properties.extend(cap_properties());
        properties.extend(recovery_properties());
        for witness in self.witnesses {
            properties.push(Property::sometimes(witness.name(), witness.condition()));
        }
        properties
    }
}

/// Nothing is under way: no plan and no request.
fn quiet(w: &World) -> bool {
    w.pending.is_empty() && w.conts.is_empty() && !w.state.failed
}

/// The caps of one export, and a request's hold on its slot.
fn cap_properties() -> [Property<Scenario>; 4] {
    [
        // A client gets out of the revoked state by freeing the revoked opens:
        // the Linux client frees no lock stateid once it saw the flag.
        always("freeing its revoked opens clears a client", |_, w| {
            w.state.states.iter().all(|(_, h)| match h.held {
                Held::Revoked { under: Some(open) } => w.state.states.get(open).is_some_and(|o| {
                    o.client == h.client && matches!(o.held, Held::Revoked { under: None })
                }),
                _ => true,
            })
        }),
        // The caps and `has_revoked` trust the tally.
        always("the tally matches the table", |_, w| {
            let count = |kind: fn(&Held<M>) -> bool| {
                w.state.states.iter().filter(|(_, h)| kind(&h.held)).count()
            };
            let tally = w.state.tally;
            tally.opens == count(|h| matches!(h, Held::Open { .. }))
                && tally.locks == count(|h| matches!(h, Held::Lock { .. }))
                && tally.revoked == count(|h| matches!(h, Held::Revoked { .. }))
        }),
        always("opens, lock states and ranges inside their caps", |_, w| {
            let s = &w.state;
            let held = |lock: bool| {
                s.states
                    .iter()
                    .filter(|(_, h)| match h.held {
                        Held::Open { .. } => !lock,
                        Held::Lock { .. } => lock,
                        Held::Revoked { .. } => false,
                    })
                    .count()
            };
            held(false) <= s.limits.opens
                && held(true) <= s.limits.lock_states
                && s.states
                    .iter()
                    .all(|(id, _)| s.ranges_of(id).count() <= s.limits.ranges_per_state)
        }),
        always("a running request keeps its slot", |_, w| {
            w.state.requests.iter().all(|(key, _)| match key {
                Key::Slot(id, n) => w
                    .state
                    .sessions
                    .get(id)
                    .is_none_or(|s| s.slots.get(n as usize).is_some()),
                Key::Bare(_) => true,
            })
        }),
    ]
}

/// What recovery promises, read from the whole world.
fn recovery_properties() -> [Property<Scenario>; 7] {
    [
        always("a refused client is never put on record", |m, w| {
            (0..m.clients).all(|c| {
                m.unrecorded & bit(c) == 0 || w.disk.records[usize::from(c)] != Some(Kind::Eligible)
            })
        }),
        always("a client granted nothing may not reclaim", |m, w| {
            !quiet(w)
                || (0..m.clients).all(|c| {
                    m.ungranted & !w.undemoted & bit(c) == 0
                        || w.granted & bit(c) != 0
                        || w.disk.records[usize::from(c)] != Some(Kind::Eligible)
                })
        }),
        always("what a client holds it may reclaim", |m, w| {
            m.recovery.is_none()
                || !quiet(w)
                || w.told.iter().all(|t| {
                    w.taken(t)
                        || w.disk.replaced & bit(t.client) != 0
                        || w.disk.records[usize::from(t.client)] != Some(Kind::Participant)
                })
        }),
        // No reclaim crosses grants: whatever a later start admits, a client
        // some start did not admit has lost its record for good.
        always("a client a start did not admit may not reclaim", |m, w| {
            (0..m.clients).all(|c| {
                w.barred & w.admits & bit(c) == 0
                    || w.state.grace_refusal(w.now, client_id(c), true).is_some()
            })
        }),
        always("grace waits only for a client on record", |_, w| {
            !w.pending.is_empty()
                || w.state.failed
                || !w.state.book.waiting()
                || w.loaded
                    .iter()
                    .any(|c| w.disk.records[usize::from(*c)].is_some())
        }),
        // Asked of the production verdict one time unit later: a reclaim
        // that succeeded leaves the next one at least a whole unit.
        always("a reclaim leaves the next one a unit", |m, w| {
            let next = w.now + 1;
            w.epoch > 0
                || w.state.failed
                || w.reclaimed_at != Some(w.now)
                || next >= 2 * m.limits.lease
                || w.state.clients.iter().all(|(id, c)| {
                    let waits = !c.complete
                        && c.record == Some(Kind::Eligible)
                        && w.loaded.contains(&index_of(id))
                        && w.disk.records[usize::from(index_of(id))] == Some(Kind::Eligible);
                    !waits || w.state.grace_refusal(next, id, true).is_none()
                })
        }),
        always("no reclaim a lease past the grace deadline", |m, w| {
            w.epoch > 0
                || w.now < 2 * m.limits.lease
                || w.state
                    .clients
                    .iter()
                    .all(|(id, _)| w.state.grace_refusal(w.now, id, true).is_some())
        }),
    ]
}

/// Whether the request just destroyed its own session, and only its
/// completion is left.
fn destroyed_own(conts: &Conts, key: Key) -> bool {
    let (Some(cont), Key::Slot(session, _)) = (conts.get(&key), key) else {
        return false;
    };
    matches!(cont.results.last(), Some(Res::Ok))
        && matches!(cont.ops.get(cont.at().wrapping_sub(1)),
            Some(Op::DestroySession { session: target }) if *target == session)
}
