//! The private `State`, and `step`, the only way it changes.

use crate::bounded::{Bounded, Limit};
use crate::files::{Forgotten, Node};
use crate::holding::{Holding, Locked};
use crate::op::{Op, StateId};
use crate::plan::{Done, Moved, Outcome, Owner, Plan, Ticket, Turn, Work};
use crate::recovery::{Book, Recovery};
use crate::reserve::{Reservations, Resource};
use crate::session::{Client, Request, Session};
use crate::types::{ClientId, Conn, Handle, Key, RequestId, SessionId, Types};
use alloc::collections::{BTreeMap, VecDeque};
use glidenfs_kernels::{courtesy::Standing, session_replay::IDENTITY_BYTES};

/// Most slots one session is granted.
pub const SLOTS: u32 = 64;
/// The largest `ca_maxresponsesize_cached` granted, as CREATE_SESSION says it.
pub(crate) const CACHED_REPLY: u32 = 2128;
/// The same, as memory is counted.
pub const CACHED_REPLY_BYTES: usize = CACHED_REPLY as usize;
/// A slot's own record, with a principal name of up to 256 bytes.
pub const RECORD_BYTES: usize = 512;
/// The tail digest of a request identity.
const DIGEST_BYTES: usize = 16;
/// Reserved for one slot: the cached reply, the request identity and the
/// record. It does not grow with `ca_maxrequestsize`.
pub const SLOT_BYTES: usize = CACHED_REPLY_BYTES + IDENTITY_BYTES + DIGEST_BYTES + RECORD_BYTES;
/// Reserved for a session beside its slots: its record and its connections.
pub const SESSION_BYTES: usize = 1024;

/// Clients one export records for a restart, and so how many it serves.
pub const RECORDS: usize = 1024;

/// The limits of one export.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Limits {
    /// Client records.
    pub clients: Limit,
    /// Sessions and the memory they reserve.
    pub sessions: Limit,
    /// Requests without SEQUENCE that may be running at once.
    pub bare: usize,
    /// Open and lock stateids, revoked ones included. An open keeps its
    /// file's handle resident, so this is also the most resident places opens
    /// can pin: the handle table must have one more for every request that
    /// can run at once.
    pub states: Limit,
    /// Open stateids, within `states`.
    pub opens: usize,
    /// Lock stateids, within `states`.
    pub lock_states: usize,
    /// Locked byte ranges.
    pub ranges: Limit,
    /// Locked byte ranges under one lock stateid.
    pub ranges_per_state: usize,
    /// Resident objects. A full table with nothing to give up refuses.
    pub handles: Limit,
    /// Buckets that remember what objects given up had ([`Forgotten`]).
    pub forgotten: usize,
    /// Files that may keep a descriptor to learn of a failed flush. Beyond it
    /// a WRITE is made stable.
    pub witnesses: usize,
    /// Courtesy clients kept at once.
    pub courtesy: usize,
    /// Places in the recovery book: confirmed clients and records nobody has
    /// come back for.
    pub records: usize,
    /// The lease, in the unit of the time given to `step`.
    pub lease: u64,
}

impl Limits {
    /// The limits a server runs one export with.
    pub fn export() -> Self {
        let limit = |count, bytes, share| Limit {
            count,
            bytes,
            share,
        };
        Self {
            // A thousand clients under one principal restart together (audit
            // row REBT); half a table is left for everyone else.
            clients: limit(4096, 4 << 20, 2048),
            sessions: limit(4096, 64 << 20, 2048),
            bare: 256,
            // Opens, and a lock state for each of `lock_states`.
            states: limit(66_560, 8 << 20, 66_560),
            opens: 1024,
            // What EFS allows one mount.
            lock_states: 65_536,
            ranges: limit(65_536, 4 << 20, 65_536),
            ranges_per_state: 4096,
            handles: limit(65_536, 16 << 20, 65_536),
            forgotten: 1 << 16,
            witnesses: 4096,
            courtesy: 128,
            records: RECORDS,
            lease: 90,
        }
    }
}

/// Memory one entry of a table takes beside the bytes it is charged: its
/// places in the tables and their indexes, rounded up.
const ENTRY_BYTES: usize = 1024;

/// What the server's machine pools let an export take more of now. Without
/// room nothing new is made, and what only gives back (CLOSE, LOCKU,
/// DESTROY_SESSION, expiry) goes on as ever.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Growth {
    /// Client records, sessions, stateids, ranges and handles.
    pub memory: bool,
    /// Handles, each of which pins a descriptor.
    pub handles: bool,
}

impl Default for Growth {
    fn default() -> Self {
        Self {
            memory: true,
            handles: true,
        }
    }
}

/// All shared protocol state of one export. Every field is private to the
/// crate. Each public method is one atomic step: it takes data, runs nothing,
/// and says what the caller has to do.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct State<T: Types> {
    pub(crate) limits: Limits,
    pub(crate) growth: Growth,
    pub(crate) clients: Bounded<ClientId, Client<T>>,
    pub(crate) sessions: Bounded<SessionId, Session<T>>,
    pub(crate) requests: Bounded<Key, Request<T>>,
    /// Open and lock stateids, by the `other` of the stateid.
    pub(crate) states: Bounded<u64, Holding<T>>,
    /// Locked ranges, by lock stateid and first byte.
    pub(crate) ranges: Bounded<(u64, u64), Locked<T>>,
    pub(crate) nodes: Bounded<T::Object, Node<T>>,
    /// Handles by last use, oldest first: what a full table gives up.
    pub(crate) idle: BTreeMap<u64, T::Object>,
    pub(crate) uses: u64,
    pub(crate) forgotten: Forgotten,
    /// The change value of an object nothing has touched in this instance.
    pub(crate) seed: u64,
    /// Witnesses held or being opened.
    pub(crate) witnesses: usize,
    /// Names removed so far, to tell a lookup that may be stale.
    pub(crate) unnamings: u64,
    pub(crate) book: Book,
    pub(crate) reserved: Reservations<T>,
    /// How many of `states` are of each kind, so that no step counts them.
    pub(crate) tally: Tally,
    /// The last `other` given out. Never reused (RFC 8881 §8.2.4).
    pub(crate) issued: u64,
    /// A flush or an undo failed: nothing may report success again.
    pub(crate) failed: bool,
    /// A step did not end.
    #[cfg(test)]
    pub(crate) spun: bool,
}

/// The entries of the stateid table by kind.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct Tally {
    pub opens: usize,
    pub locks: usize,
    pub revoked: usize,
}

/// What one step is building.
pub(crate) struct Ctx<T: Types> {
    pub now: u64,
    pub out: Outcome<T>,
    /// Waiting requests to try again.
    pub woken: VecDeque<Key>,
}

impl<T: Types> Ctx<T> {
    pub(crate) fn new(now: u64) -> Self {
        Self {
            now,
            out: Outcome::default(),
            woken: VecDeque::new(),
        }
    }

    pub(crate) fn plan(&mut self, work: Work<T>, owner: Owner) {
        self.out.plans.push(Plan {
            ticket: Ticket(owner),
            work,
        });
    }

    pub(crate) fn turn(&mut self, id: RequestId, turn: Turn<T>) {
        self.out.turns.push((id, turn));
    }

    pub(crate) fn wake(&mut self, keys: impl IntoIterator<Item = Key>) {
        self.woken.extend(keys);
    }
}

impl<T: Types> State<T> {
    /// Entries and most entries of the clients, sessions, stateids, locked
    /// ranges and resident objects.
    pub fn usage(&self) -> [(usize, usize); 5] {
        let limits = &self.limits;
        [
            (self.clients.len(), limits.clients.count),
            (self.sessions.len(), limits.sessions.count),
            (self.states.len(), limits.states.count),
            (self.ranges.len(), limits.ranges.count),
            (self.nodes.len(), limits.handles.count),
        ]
    }

    /// The state at server start. `recovery` is what the previous instance
    /// left on disk; without it nothing can be reclaimed. `seed` is this
    /// instance's first change value (`kernels::change::seed`).
    pub fn new(limits: Limits, recovery: Option<Recovery>, seed: u64) -> Self {
        let requests = limits
            .sessions
            .count
            .saturating_mul(SLOTS as usize)
            .saturating_add(limits.bare);
        Self {
            limits,
            growth: Growth::default(),
            clients: Bounded::new(limits.clients),
            sessions: Bounded::new(limits.sessions),
            requests: Bounded::new(Limit {
                count: requests,
                bytes: usize::MAX,
                share: requests,
            }),
            states: Bounded::new(limits.states),
            ranges: Bounded::new(limits.ranges),
            nodes: Bounded::new(limits.handles),
            idle: BTreeMap::new(),
            uses: 0,
            forgotten: Forgotten::new(limits.forgotten),
            seed,
            witnesses: 0,
            unnamings: 0,
            book: Book::new(recovery, limits.lease),
            reserved: Reservations::default(),
            tally: Tally::default(),
            issued: 0,
            failed: false,
            #[cfg(test)]
            spun: false,
        }
    }

    /// The bytes the tables hold, as the server's memory pool counts them.
    pub fn footprint(&self) -> usize {
        let entries = self
            .clients
            .len()
            .saturating_add(self.sessions.len())
            .saturating_add(self.states.len())
            .saturating_add(self.ranges.len())
            .saturating_add(self.nodes.len());
        self.clients
            .bytes()
            .saturating_add(self.sessions.bytes())
            .saturating_add(self.states.bytes())
            .saturating_add(self.ranges.bytes())
            .saturating_add(self.nodes.bytes())
            .saturating_add(entries.saturating_mul(ENTRY_BYTES))
    }

    /// Resident handles, each with a descriptor.
    pub fn handles(&self) -> usize {
        self.nodes.len()
    }

    /// What the next steps may add.
    pub fn set_growth(&mut self, growth: Growth) {
        self.growth = growth;
    }

    /// Run one step, then move everything it woke.
    pub(crate) fn step(
        &mut self,
        now: u64,
        apply: impl FnOnce(&mut Self, &mut Ctx<T>),
    ) -> Outcome<T> {
        let mut ctx = Ctx::new(now);
        apply(self, &mut ctx);
        // For the model: requests that wake each other for ever would hold
        // the lock for ever, so a step this long is a broken property there
        // and not a hang.
        #[cfg(test)]
        let mut moved = 0;
        while let Some(key) = ctx.woken.pop_front() {
            #[cfg(test)]
            {
                moved += 1;
                if moved > 256 {
                    self.spun = true;
                    break;
                }
            }
            self.advance(&mut ctx, key);
        }
        ctx.out
    }

    /// Start one operation of an admitted request. Its turn is in the outcome
    /// under `handle.id()`, or the request is parked.
    pub fn operation(&mut self, now: u64, handle: &Handle, op: Op<T>) -> Outcome<T> {
        let id = handle.0;
        self.step(now, |state, ctx| state.begin(ctx, id, op))
    }

    /// A plan ended. A callback's reply or timeout arrives this way too.
    pub fn finished(&mut self, now: u64, ticket: Ticket, done: Done<T>) -> Outcome<T> {
        self.step(now, |state, ctx| state.settle_plan(ctx, ticket.0, done))
    }

    /// The request is answered: record the reply in its slot and give up the
    /// slot and the lease. Call it before sending: a client may destroy the
    /// session or itself as soon as it reads the reply.
    pub fn complete(&mut self, now: u64, handle: Handle, reply: Option<T::Reply>) -> Outcome<T> {
        self.step(now, |state, ctx| state.answered(ctx, handle.0, reply))
    }

    /// A parked request reached its deadline.
    pub fn timeout(&mut self, now: u64, id: RequestId) -> Outcome<T> {
        self.step(now, |state, ctx| state.expire_wait(ctx, id))
    }

    /// What a change made on the disk outside any plan moved: an owner's.
    /// Each is noted as the same effect of a plain request is.
    pub fn made_outside(&mut self, now: u64, moved: &[Moved<T::Object>]) -> Outcome<T> {
        self.step(now, |state, ctx| {
            for &moved in moved {
                match moved {
                    Moved::Object(object) => state.bump(ctx, object),
                    Moved::Directory(dir) => {
                        state.changed(ctx, dir);
                    }
                    Moved::Name { dir, object, last } => state.unnamed(ctx, dir, object, last),
                }
            }
        })
    }

    /// The last name of `object` is gone from the disk, and no plan took it:
    /// it leaves with its last open.
    pub fn name_gone(&mut self, now: u64, object: T::Object) -> Outcome<T> {
        self.step(now, |state, ctx| {
            if let Some(node) = state.nodes.get_mut(object) {
                node.detached = true;
            }
            state.reap(&mut ctx.out, object);
        })
    }

    /// The periodic scan: leases, courtesy and grace.
    pub fn tick(&mut self, now: u64) -> Outcome<T> {
        self.step(now, |state, ctx| {
            state.tick_leases(ctx);
            state.tick_grace(ctx);
        })
    }

    /// Some client with a running lease holds a session, or grace still
    /// waits for one to come back. A courtesy client, whose lease lapsed,
    /// does not count.
    pub fn busy(&self) -> bool {
        self.book.waiting()
            || self
                .clients
                .iter()
                .any(|(id, c)| c.standing == Standing::Active && self.has_session(id))
    }

    /// The client answered on a session's backchannel (§8.3). It does not
    /// bring back a client whose lease already ran out.
    pub fn renew_session(&mut self, now: u64, session: SessionId) {
        let Some(client) = self.sessions.get(session).map(|s| s.client) else {
            return;
        };
        let lease = self.limits.lease;
        if let Some(c) = self.clients.get_mut(client)
            && (c.standing == Standing::Active && now < c.renewed.saturating_add(lease))
        {
            c.renewed = now;
        }
    }

    /// A flush, an undo or a recovery write failed: the export no longer
    /// reports success. The server's own operations ask before they run.
    pub fn fenced(&self) -> bool {
        self.failed
    }

    /// A connection closed.
    pub fn closed(&mut self, conn: Conn) {
        self.unbind(conn);
    }

    /// The export stops reporting success. Everyone waiting is told now.
    pub(crate) fn fence(&mut self, ctx: &mut Ctx<T>) {
        if !self.failed {
            self.failed = true;
            ctx.wake(self.reserved.everyone());
        }
    }

    pub(crate) fn wake(&mut self, ctx: &mut Ctx<T>, resource: Resource<T>) {
        ctx.wake(self.reserved.waiters(resource));
    }

    pub(crate) fn fresh_stateid(&mut self) -> StateId {
        self.issued = self.issued.saturating_add(1);
        StateId {
            seq: 1,
            other: self.issued,
        }
    }
}
