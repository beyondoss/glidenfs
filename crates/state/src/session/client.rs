//! The client record and EXCHANGE_ID (RFC 8881 §18.35).

use super::{Busy, Next, Stage};
use crate::op::MAX_OWNER;
use crate::reply::{Res, Status};
use crate::room::{Room, client_bytes};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::{Principal, same_principal},
    courtesy::Standing,
    grace::Kind,
    principal::{self as binding, Exchange, Held},
    session_replay::Phase,
};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Client<T: Types> {
    pub owner: Vec<u8>,
    pub verifier: u64,
    /// RFC 8881 §18.35.4: who established the record.
    pub principal: Principal,
    /// `spo_must_enforce` under SP4_MACH_CRED.
    pub machine: Option<u64>,
    pub confirmed: bool,
    /// The one-slot CREATE_SESSION reply cache (§18.36.4).
    pub create: Phase,
    pub created: Option<Res<T>>,
    pub renewed: u64,
    pub standing: Standing,
    pub busy: Option<Busy>,
    /// Requests of this client that are running or waiting.
    pub running: u32,
    /// What its record on disk lets it do after a restart.
    pub record: Option<Kind>,
    /// It has sent its global RECLAIM_COMPLETE.
    pub complete: bool,
    /// It holds folders as an owner of the ownership program. Not saved: the
    /// owner says HELLO again after a restart.
    pub owner_holds: bool,
}

/// What a new client record is made from.
pub(crate) struct NewClient<'a> {
    pub fresh: ClientId,
    pub owner: &'a [u8],
    pub verifier: u64,
    pub update: bool,
    pub machine: Option<u64>,
}

/// The `eir_sequenceid` the next CREATE_SESSION must carry.
fn serial_after(create: Phase) -> u32 {
    match create {
        Phase::New | Phase::Retired => 1,
        Phase::Running { serial } | Phase::Done { serial, .. } => serial.wrapping_add(1),
    }
}

impl<T: Types> State<T> {
    /// The record of `owner` that is, or is not, confirmed.
    pub(crate) fn record_of(&self, owner: &Vec<u8>, confirmed: bool) -> Option<ClientId> {
        self.clients.by(owner).find(|id| {
            self.clients
                .get(*id)
                .is_some_and(|c| c.confirmed == confirmed)
        })
    }

    pub(crate) fn has_session(&self, client: ClientId) -> bool {
        self.sessions.by(&client).next().is_some()
    }

    /// Whether the record has state another principal must not destroy.
    fn in_use(&self, id: ClientId, c: &Client<T>, now: u64) -> bool {
        let leased = now.saturating_sub(c.renewed) < self.limits.lease;
        c.owner_holds || c.running > 0 || leased && (self.has_session(id) || self.has_state(id))
    }

    /// RFC 8881 §18.35.4. The principal kernel picks the case.
    pub(super) fn exchange(&mut self, ctx: &mut Ctx<T>, key: Key, new: NewClient<'_>) -> Next<T> {
        let NewClient {
            owner,
            verifier,
            update,
            machine,
            fresh,
        } = new;
        let Some(req) = self.requests.get(key) else {
            return Next::fail(Status::Inval);
        };
        let who = req.caller.principal.clone();
        if owner.len() > MAX_OWNER {
            return Next::fail(Status::Inval);
        }
        let owner = owner.to_vec();
        if let Some(next) = self.confirmed_record(ctx, key, &owner, &who, (verifier, update)) {
            return next;
        }
        let pending = self.record_of(&owner, false);
        if let Some(old) = pending {
            if self.clients.get(old).is_some_and(|c| c.busy.is_some()) {
                return Next::fail(Status::Delay);
            }
            self.drop_state(ctx, old);
        }
        if self.clients.get(fresh).is_some() {
            return Next::fail(Status::Delay);
        }
        let client = Client {
            owner,
            verifier,
            principal: who,
            machine: machine.map(binding::machine_enforced),
            confirmed: false,
            create: Phase::New,
            created: None,
            renewed: ctx.now,
            standing: Standing::Active,
            busy: None,
            running: 0,
            record: None,
            complete: false,
            owner_holds: false,
        };
        self.add_unconfirmed(ctx, key, fresh, client)
    }

    /// The cases of §18.35.4 that the confirmed record of `owner` answers.
    /// `None` when a new unconfirmed record is to be made.
    fn confirmed_record(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        owner: &Vec<u8>,
        who: &Principal,
        (verifier, update): (u64, bool),
    ) -> Option<Next<T>> {
        let confirmed = self.record_of(owner, true);
        let record = confirmed.and_then(|id| self.clients.get(id).map(|c| (id, c)));
        if record.is_some_and(|(_, c)| c.busy.is_some()) {
            return Some(Next::fail(Status::Delay));
        }
        let held = record.map(|(id, c)| {
            let same = same_principal(&c.principal, who);
            Held {
                same_principal: same,
                same_verifier: c.verifier == verifier,
                live: !same && self.in_use(id, c, ctx.now),
            }
        });
        // Grace still waits for another principal's client of this name: the
        // answer is the one a confirmed client's would get.
        if record.is_none()
            && let Some(verdict) = self.book.held_by_another(owner, who, verifier, update)
        {
            return refused(verdict);
        }
        let exchange = binding::exchange(held, update);
        if let Some(next) = refused(exchange) {
            return Some(next);
        }
        let next = match (exchange, record) {
            (Exchange::Reuse | Exchange::Update, Some((id, c))) => Next::Done(Res::Client {
                client: id,
                serial: serial_after(c.create),
                confirmed: true,
                machine: c.machine,
            }),
            // A record without a live lease may still have opens, as a
            // courtesy client: its loss goes on disk before it goes.
            (Exchange::Replace, Some((id, _))) if self.has_state(id) => {
                self.record_first_forget(ctx, key, id)
            }
            (Exchange::Replace, Some((id, _))) => self.forget(id),
            _ => return None,
        };
        Some(next)
    }

    fn add_unconfirmed(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        fresh: ClientId,
        client: Client<T>,
    ) -> Next<T> {
        // §18.35.4: at most `PENDING_TOTAL` records wait to be confirmed,
        // however much room the table has.
        if let Some(victim) = self.pending_victim() {
            self.drop_state(ctx, victim);
        }
        let who = client.principal.clone();
        if !self.growth.memory || !self.clients.fits(&who, 1, client_bytes::<T>(&client.owner)) {
            return self.shed(ctx, key, &who);
        }
        let machine = client.machine;
        if self.clients.insert(fresh, &who, client).is_err() {
            return Next::fail(Status::Delay);
        }
        Next::Done(Res::Client {
            client: fresh,
            serial: 1,
            confirmed: false,
            machine,
        })
    }

    /// The table is full for `who`. A dead client goes first; else `who` gives
    /// up its own oldest record that holds nothing (§2.4.2: the server "MAY choose to unilaterally release
    /// the client ID in order to conserve resources"). Nobody else's record is
    /// given up for `who`.
    fn shed(&mut self, ctx: &mut Ctx<T>, key: Key, who: &Principal) -> Next<T> {
        if let Some(next) = self.make_room(ctx, key, Room::Clients) {
            return next;
        }
        let idle = |id: ClientId, c: &Client<T>| {
            c.busy.is_none()
                && c.running == 0
                && same_principal(&c.principal, who)
                && !self.has_session(id)
                && !self.has_state(id)
                && !c.owner_holds
        };
        let victim = self
            .clients
            .iter()
            .filter(|(id, c)| idle(*id, c))
            .min_by_key(|(_, c)| (c.confirmed, c.renewed))
            .map(|(id, c)| (id, c.confirmed));
        match victim {
            Some((id, true)) => self.forget(id),
            Some((id, false)) => {
                self.drop_state(ctx, id);
                Next::Again(Stage::Start)
            }
            None => Next::fail(Status::Delay),
        }
    }

    /// The unconfirmed record to drop once `principal::PENDING_TOTAL` are held.
    fn pending_victim(&self) -> Option<ClientId> {
        let mut holders: Vec<(&Principal, usize, ClientId, u64)> = Vec::new();
        let mut total = 0;
        for (id, c) in self.clients.iter().filter(|(_, c)| !c.confirmed) {
            total = usize::saturating_add(total, 1);
            match holders.iter_mut().find(|h| h.0 == &c.principal) {
                Some(h) => {
                    h.1 = h.1.saturating_add(1);
                    if c.renewed < h.3 {
                        (h.2, h.3) = (id, c.renewed);
                    }
                }
                None => holders.push((&c.principal, 1, id, c.renewed)),
            }
        }
        let counts: Vec<usize> = holders.iter().map(|h| h.1).collect();
        holders
            .get(binding::pending_victim(&counts, total)?)
            .map(|h| h.2)
    }
}

/// The answer to an EXCHANGE_ID the principal rules refuse (§18.35.4).
fn refused<T: Types>(verdict: Exchange) -> Option<Next<T>> {
    let status = match verdict {
        Exchange::NoEnt => Status::NoEnt,
        Exchange::NotSame => Status::NotSame,
        Exchange::Perm => Status::Perm,
        Exchange::InUse => Status::ClidInUse,
        Exchange::New
        | Exchange::Reuse
        | Exchange::Restart
        | Exchange::Replace
        | Exchange::Update => return None,
    };
    Some(Next::fail(status))
}
