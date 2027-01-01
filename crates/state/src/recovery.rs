//! The recovery book and the grace period (RFC 8881 §§8.4.2, 8.4.3). The
//! decisions are the `grace` kernel's.

use crate::bounded::{Bounded, Limit, Weigh};
use crate::carry::{CarriedBook, CarriedRecovered};
use crate::plan::{Done, Owner, Work};
use crate::reply::{Res, Status};
use crate::session::{Busy, Next};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::{Principal, same_principal},
    grace::{self, Admission, Completion, Kind, Opening, Place, Request, Standing},
    principal::{self as binding, Exchange, Held},
};

/// One client's record as the previous instance left it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Recovered {
    /// co_ownerid.
    pub owner: Vec<u8>,
    /// co_verifier.
    pub verifier: u64,
    /// What it may do.
    pub kind: Kind,
    /// Who established it. Only this principal takes it up.
    pub principal: Principal,
}

/// One record as it was read from disk, before the grant has been asked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Found {
    /// co_ownerid.
    pub owner: Vec<u8>,
    /// co_verifier.
    pub verifier: u64,
    /// What it may do.
    pub kind: Kind,
    /// Who established it; `None` when nobody the grant names did.
    pub principal: Option<Principal>,
}

/// What a server start found on disk.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Recovery {
    /// The records.
    pub records: Vec<Recovered>,
    /// When the grace period ends, in the unit of the time given to `step`.
    pub deadline: u64,
}

impl Recovery {
    /// The records `found` that are still their clients' under this start's
    /// grant (`grace::carried`): `admits` says whether it admits a principal,
    /// `same_terms` whether the export acts for callers as it did when they
    /// were written. When any is lost, `write` puts the rest on disk before
    /// this returns, so no later start finds what this one lost; when none is,
    /// nothing is written. A failed write gives no records: nothing may be
    /// served.
    pub fn under_grant<E>(
        found: Vec<Found>,
        deadline: u64,
        same_terms: bool,
        admits: impl Fn(&Principal) -> bool,
        write: impl FnOnce(&[Recovered]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let count = found.len();
        let records: Vec<Recovered> = found
            .into_iter()
            .filter_map(|f| {
                let principal = f.principal?;
                grace::carried(admits(&principal), same_terms).then_some(Recovered {
                    owner: f.owner,
                    verifier: f.verifier,
                    kind: f.kind,
                    principal,
                })
            })
            .collect();
        match grace::opening(count.saturating_sub(records.len())) {
            Opening::Rewrite => write(&records)?,
            Opening::AsItIs => {}
        }
        Ok(Self { records, deadline })
    }
}

impl Weigh for Recovered {
    type By = Vec<u8>;
    fn weight(&self) -> usize {
        let name = match &self.principal {
            Principal::Peer(_) => 0,
        };
        size_of::<Self>()
            .saturating_add(self.owner.len())
            .saturating_add(name)
    }
    fn by(&self) -> [Option<Vec<u8>>; 2] {
        [Some(self.owner.clone()), None]
    }
}

/// Whom grace still waits for.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Book {
    enabled: bool,
    pending: Bounded<usize, Recovered>,
    deadline: u64,
    /// Reclaims extend the deadline no further than this.
    latest: u64,
    /// The record being deleted. What depends on it waits.
    expiring: Option<usize>,
}

impl Book {
    #[allow(clippy::disallowed_macros, reason = "debug_assert: debug builds only")]
    pub(crate) fn new(recovery: Option<Recovery>, lease: u64) -> Self {
        let enabled = recovery.is_some();
        let (records, deadline) = recovery.map_or((Vec::new(), 0), |r| (r.records, r.deadline));
        // What the snapshot holds is already bounded where it is loaded.
        let mut pending = Bounded::new(Limit {
            count: records.len(),
            bytes: usize::MAX,
            share: records.len(),
        });
        for (at, record) in records.into_iter().enumerate() {
            let kept = pending.insert(at, &Principal::Peer(0), record);
            debug_assert!(kept.is_ok(), "sized for them");
        }
        Self {
            enabled,
            pending,
            deadline,
            latest: deadline.saturating_add(lease),
            expiring: None,
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    /// What a server that takes over goes on with; `None` while a record is
    /// being deleted.
    pub(crate) fn carry(&self) -> Option<CarriedBook> {
        if self.expiring.is_some() {
            return None;
        }
        let pending = self.pending.iter();
        Some(CarriedBook {
            deadline: self.deadline,
            latest: self.latest,
            pending: pending
                .map(|(at, record)| CarriedRecovered::of(at, record))
                .collect(),
        })
    }

    /// The grace period of the server this one takes over from. `None` when
    /// the records do not fit.
    pub(crate) fn restore(&mut self, carried: CarriedBook) -> Option<()> {
        let count = carried.pending.len();
        let mut pending = Bounded::new(Limit {
            count,
            bytes: usize::MAX,
            share: count,
        });
        for record in carried.pending {
            let (at, record) = record.taken();
            pending.insert(at, &Principal::Peer(0), record).ok()?;
        }
        self.pending = pending;
        self.deadline = carried.deadline;
        self.latest = carried.latest;
        Some(())
    }

    /// Some client may still reclaim, so no new state is granted.
    pub(crate) fn waiting(&self) -> bool {
        self.pending.iter().next().is_some()
    }

    /// Grace still runs at `now`.
    pub(crate) fn in_grace(&self, now: u64) -> bool {
        now < self.deadline && self.waiting()
    }

    fn at(&self, owner: &Vec<u8>) -> Option<(usize, &Recovered)> {
        let at = self.pending.by(owner).next()?;
        Some((at, self.pending.get(at)?))
    }

    /// A reclaim succeeded: leave a little longer for the next one. `now` is
    /// whole time units, and a reclaim is admitted only before the deadline,
    /// so two units are the least that leaves one whole unit more.
    pub(crate) fn progress(&mut self, now: u64) {
        self.deadline = self.deadline.max(now.saturating_add(2).min(self.latest));
    }

    /// A client confirmed. Returns its durable record; one of an earlier
    /// incarnation is gone.
    pub(crate) fn confirm(
        &mut self,
        owner: &Vec<u8>,
        verifier: u64,
        who: &Principal,
    ) -> Option<Kind> {
        if !self.enabled {
            return Some(Kind::Eligible);
        }
        let (at, record) = self.at(owner)?;
        if record.verifier == verifier && same_principal(&record.principal, who) {
            return (!self.expiring(owner)).then_some(record.kind);
        }
        self.pending.remove(at);
        None
    }

    /// What EXCHANGE_ID by `who` for `owner`, which has no confirmed client,
    /// answers while grace still waits for a record of another principal: what
    /// it would answer were that client confirmed and its lease running
    /// (§18.35.4). `None` when the name is free: no record, or `who`'s own.
    pub(crate) fn held_by_another(
        &self,
        owner: &Vec<u8>,
        who: &Principal,
        verifier: u64,
        update: bool,
    ) -> Option<Exchange> {
        let (_, record) = self.at(owner)?;
        if same_principal(&record.principal, who) {
            return None;
        }
        let held = Held {
            same_principal: false,
            same_verifier: record.verifier == verifier,
            live: true,
        };
        Some(binding::exchange(Some(held), update))
    }

    /// Whether `owner`'s record is on its way out.
    fn expiring(&self, owner: &Vec<u8>) -> bool {
        self.at(owner)
            .is_some_and(|(at, _)| self.expiring == Some(at))
    }

    /// The record of this incarnation is gone from disk: grace no longer
    /// waits for it.
    pub(crate) fn withdraw(&mut self, owner: &Vec<u8>, verifier: u64) {
        if self.at(owner).is_some_and(|(_, r)| r.verifier == verifier) {
            self.forget(owner);
        }
    }

    fn forget(&mut self, owner: &Vec<u8>) {
        if let Some((at, _)) = self.at(owner) {
            self.pending.remove(at);
        }
    }
}

/// What a request for an open or a lock asks of grace.
pub(crate) fn asked(reclaim: bool, held: bool) -> Request {
    match (reclaim, held) {
        (true, _) => Request::Reclaim,
        (false, true) => Request::Held,
        (false, false) => Request::New,
    }
}

impl<T: Types> State<T> {
    /// Whether a confirmed, or confirming, client is `owner`'s.
    fn has_place(&self, owner: &Vec<u8>) -> bool {
        self.clients.by(owner).any(|id| {
            self.clients
                .get(id)
                .is_some_and(|c| c.confirmed || c.busy == Some(Busy::Confirming))
        })
    }

    /// What `owner`, about to be confirmed, gets of the book. A place is taken
    /// by each owner with a confirmed or confirming client, and by each record
    /// grace still waits for whose owner has not come back.
    pub(crate) fn place_of(&self, owner: &Vec<u8>) -> Place {
        let clients = self.clients.iter().filter(|(id, c)| {
            c.confirmed
                || c.busy == Some(Busy::Confirming)
                    && self
                        .record_of(&c.owner, true)
                        .is_none_or(|other| other == *id)
        });
        let unclaimed = self
            .book
            .pending
            .iter()
            .filter(|(_, r)| !self.has_place(&r.owner))
            .count();
        let known = self.has_place(owner) || self.book.at(owner).is_some();
        let held = clients.count().saturating_add(unclaimed);
        grace::place(held, known, unclaimed > 0, self.limits.records)
    }

    /// May `client` be given state now? `Ok(true)` when its record must first
    /// be made eligible (§8.4.3: on disk before the first new state).
    fn grace_verdict(&self, client: ClientId, request: Request, now: u64) -> Result<bool, Status> {
        let c = self.clients.get(client).ok_or(Status::StaleClientId)?;
        let pending = request == Request::Reclaim
            && now < self.book.deadline
            && self
                .book
                .at(&c.owner)
                .is_some_and(|(_, r)| r.verifier == c.verifier);
        let who = Standing {
            record: c.record,
            complete: c.complete,
            pending,
            waiting: self.book.waiting(),
        };
        match grace::admit(who, request) {
            Admission::NoGrace => Err(Status::NoGrace),
            Admission::Wait => Err(Status::Grace),
            // A client with no record that completed was never confirmed
            // against the book.
            // One with a first state may be recorded with losses it has not
            // acknowledged (§18.38.3): what is revoked has no file
            // (`State::image`), so no reclaim gets what another was given.
            Admission::Inconsistent | Admission::First => Ok(true),
            Admission::Reclaim | Admission::Ordinary => Ok(false),
        }
    }

    /// The status grace alone would answer a request for new state, or for a
    /// reclaim. For the OPEN claims a server refuses without asking State for
    /// anything (§18.16.3).
    pub fn grace_refusal(&self, now: u64, client: ClientId, reclaim: bool) -> Option<Status> {
        self.grace_verdict(client, asked(reclaim, false), now).err()
    }

    /// Whether a grant to `client` would first write its record. A server
    /// can then find what the disk would refuse before anything is written.
    pub fn records_first(&self, now: u64, client: ClientId) -> bool {
        // `record_eligible` writes again while a record is on its way to disk.
        let writing = self.clients.get(client).is_some_and(|c| c.busy.is_some());
        writing || matches!(self.grace_verdict(client, Request::New, now), Ok(true))
    }

    /// What grace alone answers this request (§8.4.2.1), before anything else
    /// is looked at.
    pub(crate) fn refused_by_grace(
        &self,
        now: u64,
        client: ClientId,
        request: Request,
    ) -> Option<Next<T>> {
        self.grace_verdict(client, request, now)
            .err()
            .map(Next::fail)
    }

    /// The record that outlives this server makes the client eligible before
    /// its first new state (§8.4.3). Asked once nothing else can refuse the
    /// grant, so a refused request writes nothing. `None` to go ahead; else
    /// what to do instead.
    pub(crate) fn record_eligible(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        client: ClientId,
        request: Request,
    ) -> Option<Next<T>> {
        // A record being written is not yet what it will say: decide again
        // once it is.
        if request != Request::Reclaim && self.clients.get(client).is_some_and(|c| c.busy.is_some())
        {
            self.release(ctx, key);
            return Some(self.write_record_first(ctx, key, client, Kind::Eligible));
        }
        match self.grace_verdict(client, request, ctx.now) {
            Err(status) => Some(Next::fail(status)),
            Ok(true) => {
                self.release(ctx, key);
                if let Some(req) = self.requests.get_mut(key) {
                    req.promoted = true;
                }
                Some(self.write_record_first(ctx, key, client, Kind::Eligible))
            }
            Ok(false) => {
                // With nothing held yet, this grant is what the record stands
                // on: should it and every other such grant fail, the last one
                // takes the record back.
                if request != Request::Reclaim
                    && !self.has_state(client)
                    && let Some(req) = self.requests.get_mut(key)
                {
                    req.promoted = true;
                }
                None
            }
        }
    }

    /// The operation that made the client eligible failed and left it nothing:
    /// it takes no reclaim authority from that. A crash before this write
    /// leaves the record eligible, as a crash before the grant would.
    pub(crate) fn demote(&mut self, ctx: &mut Ctx<T>, key: Key) {
        let Some(client) = self.client_of(key) else {
            return;
        };
        // Another request of this client may be granting it state now.
        let granting = self
            .requests
            .iter()
            .any(|(other, r)| other != key && r.pinned == Some(client) && r.promoted);
        let alone = !granting
            && self
                .clients
                .get(client)
                .is_some_and(|c| c.record == Some(Kind::Eligible));
        let holds = self.has_state(client);
        if alone && self.book.enabled() && !self.failed && !holds {
            self.write_record(ctx, client, Some(Kind::Participant));
        }
    }

    /// RFC 8881 §18.51.3. The record that outlives this server is written
    /// before the client is told it is complete.
    pub(crate) fn reclaim_complete(&mut self, ctx: &mut Ctx<T>, key: Key) -> Next<T> {
        let Some(client) = self.client_of(key) else {
            return Next::fail(Status::Inval);
        };
        let Some(c) = self.clients.get(client) else {
            return Next::fail(Status::StaleClientId);
        };
        if grace::complete(c.complete) == Completion::Already {
            return Next::fail(Status::CompleteAlready);
        }
        // The record it would rely on is being deleted.
        if self.book.expiring(&c.owner) {
            return Next::fail(Status::Delay);
        }
        let kind = grace::completion(c.record, self.has_state(client));
        if self.book.enabled() && c.record != Some(kind) {
            return self.write_record_first(ctx, key, client, kind);
        }
        let owner = c.owner.clone();
        self.book.forget(&owner);
        if let Some(c) = self.clients.get_mut(client) {
            c.complete = true;
        }
        Next::Done(Res::Ok)
    }

    /// §8.4.2.1: at the deadline the clients that did not come back lose the
    /// right to, on disk, before anyone is granted what they held. One record
    /// at a time.
    pub(crate) fn tick_grace(&mut self, ctx: &mut Ctx<T>) {
        if ctx.now < self.book.deadline || self.book.expiring.is_some() {
            return;
        }
        if let Some((record, _)) = self.book.pending.iter().next() {
            self.book.expiring = Some(record);
            ctx.plan(Work::Expire { record }, Owner::Grace(record));
        }
    }

    /// A failed deletion is tried again at the next scan.
    pub(crate) fn expired(&mut self, ctx: &mut Ctx<T>, record: usize, done: Done<T>) {
        self.book.expiring = None;
        if !matches!(done, Done::Ok) || self.failed {
            return;
        }
        if let Some(gone) = self.book.pending.remove(record) {
            let ids: Vec<ClientId> = self.clients.by(&gone.owner).collect();
            for id in ids {
                if let Some(c) = self.clients.get_mut(id) {
                    c.record = None;
                }
            }
        }
        self.tick_grace(ctx);
    }

    /// The SEQ4_STATUS_RESTART_RECLAIM_NEEDED flag (§18.46.3).
    pub(crate) fn reclaim_needed(&self, client: ClientId) -> bool {
        self.clients.get(client).is_some_and(|c| {
            grace::reclaim_needed(Standing {
                record: c.record,
                complete: c.complete,
                // Looked up only while grace runs: asked on every SEQUENCE.
                pending: self.book.waiting() && self.book.at(&c.owner).is_some(),
                waiting: self.book.waiting(),
            })
        })
    }
}
