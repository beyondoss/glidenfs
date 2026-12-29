//! CREATE_SESSION, which confirms the client (RFC 8881 §18.36).

use super::{Busy, Next, Session, Stage};
use crate::op::MAX_OPS;
use crate::plan::{Done, Table, Work};
use crate::reply::{Res, Status};
use crate::room::Room;
use crate::state::{CACHED_REPLY, Ctx, SESSION_BYTES, SLOT_BYTES, SLOTS, State};
use crate::types::{Channel, ClientId, Conn, Key, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::{Principal, same_principal},
    budget,
    grace::Place,
    principal as binding,
    session_replay::{Phase, Retry, Verdict, decide, finished, started},
};

/// The most book places `budget::grant_slots` reasons about.
const MOST_PLACES: u64 = 1 << 20;

/// The arguments of CREATE_SESSION.
pub(crate) struct NewSession<T: Types> {
    pub client: ClientId,
    pub serial: u32,
    pub fore: Channel,
    pub back: Channel,
    pub backchannel: bool,
    pub callback: Result<T::Callback, Status>,
    pub fresh: SessionId,
}

/// What [`State::confirmable`] found of the client's record.
struct Confirming {
    client: ClientId,
    confirmed: bool,
    owner: Vec<u8>,
    verifier: u64,
    principal: Principal,
    replaces: Option<ClientId>,
}

/// The cache as it was before `serial` began.
fn previous_phase(serial: u32) -> Phase {
    match serial.wrapping_sub(1) {
        0 => Phase::New,
        serial => Phase::Done {
            serial,
            replayable: true,
        },
    }
}

impl<T: Types> State<T> {
    /// RFC 8881 §18.36. The CREATE_SESSION cache is one slot, so the replay
    /// kernel decides it.
    pub(super) fn create_session(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        new: NewSession<T>,
    ) -> Next<T> {
        let NewSession {
            client,
            serial,
            fore,
            back,
            backchannel,
            callback,
            fresh,
        } = new;
        let Some(req) = self.requests.get(key) else {
            return Next::fail(Status::Inval);
        };
        let (who, conn) = (req.caller.principal.clone(), req.conn);
        let own = req.pinned;
        if let Some(answer) = self.create_replay(client, serial, &who, conn) {
            return answer;
        }
        if self.failed {
            return Next::fail(Status::Io);
        }
        let callback = match callback {
            Ok(callback) => callback,
            // §15.1.1.3: DELAY is transient, so the same csa_sequence retries.
            Err(Status::Delay) => return Next::fail(Status::Delay),
            Err(status) => {
                let res = Res::Failed(status);
                self.finish_create(client, serial, res.clone());
                return Next::Done(res);
            }
        };
        let confirming = match self.confirmable(client, own, fore.slots) {
            Ok(confirming) => confirming,
            Err(status) => return Next::fail(status),
        };
        let replaces = confirming.replaces;
        if self.sessions.get(fresh).is_some() {
            return Next::fail(Status::Delay);
        }
        if !confirming.confirmed
            && self.book.enabled()
            && let Some(next) = self.take_place(ctx, key, (client, serial), &confirming.owner)
        {
            return next;
        }
        // Room first: the session is charged before the disk changes.
        // §18.36.3: only downwards.
        let fore = Channel {
            slots: self.slots_for(fore.slots.min(SLOTS)),
            ops: fore.ops.min(MAX_OPS),
            cached: fore.cached.min(CACHED_REPLY),
            ..fore
        };
        let session = Session::new(client, (fore, back), callback, conn, backchannel);
        if let Some(next) = self.room_for_session(ctx, key, &who, &session, replaces) {
            return next;
        }
        if self.sessions.insert(fresh, &who, session).is_err() {
            let res = Res::Failed(Status::NoSpace);
            self.finish_create(client, serial, res.clone());
            return Next::Done(res);
        }
        if confirming.confirmed {
            return Next::Done(self.open_session(client, serial, fresh));
        }
        self.write_confirmation(serial, fresh, confirming)
    }

    /// A place in the recovery book for the client being confirmed, or what
    /// to do instead: give up a dead client's, wait for grace, or refuse.
    fn take_place(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        (client, serial): (ClientId, u32),
        owner: &Vec<u8>,
    ) -> Option<Next<T>> {
        let verdict = self.place_of(owner);
        if verdict == Place::Take {
            return None;
        }
        if let Some(next) = self.make_room(ctx, key, Room::Records) {
            return Some(next);
        }
        ctx.out.full = Some(Table::ClientPlaces);
        if verdict == Place::Wait {
            return Some(Next::fail(Status::Delay));
        }
        let res = Res::Failed(Status::NoSpace);
        self.finish_create(client, serial, res.clone());
        Some(Next::Done(res))
    }

    /// The fore slots of a new session: what is asked, or fewer when the rest
    /// of the clients the book holds could not all be given theirs.
    fn slots_for(&self, asked: u32) -> u32 {
        let others = self
            .limits
            .records
            .saturating_sub(self.sessions.len().saturating_add(1));
        let bytes = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        budget::grant_slots(
            asked,
            bytes(self.sessions.free_bytes()),
            bytes(others).min(MOST_PLACES),
            bytes(SESSION_BYTES),
            bytes(SLOT_BYTES),
        )
    }

    /// The principal check and the reply cache. `None` when the request is
    /// new and is to run.
    fn create_replay(
        &mut self,
        client: ClientId,
        serial: u32,
        who: &Principal,
        conn: Conn,
    ) -> Option<Next<T>> {
        let Some(record) = self.clients.get(client) else {
            return Some(Next::fail(Status::StaleClientId));
        };
        // §18.36.4 phase 3: decided before the reply cache, so another
        // principal can neither confirm the record nor read a session ID.
        if !binding::create_session(same_principal(&record.principal, who)) {
            return Some(Next::fail(Status::ClidInUse));
        }
        let same = Retry {
            request: true,
            caller: true,
        };
        Some(match decide(record.create, serial, same) {
            Verdict::Run => return None,
            Verdict::Replay => {
                let cached = record.created.clone();
                // §2.10.3.1: the connection that carried the request is
                // associated with the session, a retransmission's too.
                if let Some(Res::Session { session, .. }) = &cached
                    && let Some(session) = self.sessions.get_mut(*session)
                {
                    session.bind(conn);
                }
                Next::Done(cached.unwrap_or(Res::Failed(Status::SeqMisordered)))
            }
            Verdict::Delay => Next::fail(Status::Delay),
            _ => Next::fail(Status::SeqMisordered),
        })
    }

    /// Whether `client` can take a session now, and which confirmed record of
    /// the same owner confirming it would replace. `own` is the client of the
    /// request's SEQUENCE.
    fn confirmable(
        &self,
        client: ClientId,
        own: Option<ClientId>,
        slots: u32,
    ) -> Result<Confirming, Status> {
        let Some(record) = self.clients.get(client) else {
            return Err(Status::StaleClientId);
        };
        if slots == 0 {
            return Err(Status::Inval);
        }
        if record.busy.is_some() {
            return Err(Status::Delay);
        }
        let replaces = self
            .record_of(&record.owner, true)
            .filter(|id| *id != client);
        let pinned = replaces
            .and_then(|id| self.clients.get(id))
            .is_some_and(|c| c.busy.is_some() || c.running > u32::from(own == replaces));
        if pinned {
            return Err(Status::Delay);
        }
        Ok(Confirming {
            client,
            confirmed: record.confirmed,
            owner: record.owner.clone(),
            verifier: record.verifier,
            principal: record.principal.clone(),
            replaces,
        })
    }

    /// Room for `session` in the table, or what to do before trying again.
    fn room_for_session(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        who: &Principal,
        session: &Session<T>,
        replaces: Option<ClientId>,
    ) -> Option<Next<T>> {
        // A restarted client's new session takes the room of the old one's.
        // They go before the record is written, not after: the write can only
        // succeed or leave the disk unknown, and that fences the export.
        let mut freed = false;
        if let Some(old) = replaces {
            let held: Vec<SessionId> = self.sessions.by(&old).collect();
            if !self.sessions.fits(who, 1, session.bytes())
                && self
                    .sessions
                    .fits_without(who, session.bytes(), held.iter().copied())
            {
                for id in held {
                    self.remove_session(ctx, id);
                    freed = true;
                }
            }
        }
        // One that takes the room of another adds nothing.
        let room = self.growth.memory || freed;
        if room && self.sessions.fits(who, 1, session.bytes()) {
            return None;
        }
        let next = self.make_room(ctx, key, Room::Sessions);
        if next.is_none() && !room {
            self.release(ctx, key);
            return Some(Next::fail(Status::Delay));
        }
        next
    }

    /// The first session of a record confirms it, which goes on disk first.
    fn write_confirmation(
        &mut self,
        serial: u32,
        session: SessionId,
        confirming: Confirming,
    ) -> Next<T> {
        let Confirming {
            client,
            owner,
            verifier,
            principal,
            replaces,
            ..
        } = confirming;
        if let Some(c) = self.clients.get_mut(client) {
            c.busy = Some(Busy::Confirming);
            c.create = started(serial);
        }
        if let Some(c) = replaces.and_then(|id| self.clients.get_mut(id)) {
            c.busy = Some(Busy::Confirming);
        }
        let stage = Stage::Confirming {
            client,
            session,
            replaces,
        };
        let work = Work::Confirm {
            client,
            owner,
            verifier,
            principal,
            replaces,
        };
        Next::Run(stage, work)
    }

    fn finish_create(&mut self, client: ClientId, serial: u32, res: Res<T>) {
        if let Some(c) = self.clients.get_mut(client) {
            c.create = finished(serial, true, 1);
            c.created = Some(res);
        }
    }

    fn open_session(&mut self, client: ClientId, serial: u32, id: SessionId) -> Res<T> {
        let (mut fore, mut back) = (Channel::default(), Channel::default());
        let mut backchannel = false;
        if let Some(session) = self.sessions.get_mut(id) {
            session.live = true;
            (fore, back) = (session.fore, session.back_channel);
            backchannel = session.back.is_some();
        }
        let res = Res::Session {
            session: id,
            fore,
            back,
            backchannel,
        };
        self.finish_create(client, serial, res.clone());
        res
    }

    /// The record is on disk, or nothing changed.
    pub(super) fn confirmed(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        client: ClientId,
        session: SessionId,
        replaces: Option<ClientId>,
        done: Done<T>,
    ) -> Next<T> {
        let previous = self.clients.get(client).map(|c| c.create);
        for id in [Some(client), replaces].into_iter().flatten() {
            if let Some(c) = self.clients.get_mut(id) {
                c.busy = None;
            }
        }
        let serial = match previous {
            Some(Phase::Running { serial }) => serial,
            _ => return Next::fail(Status::StaleClientId),
        };
        if !matches!(done, Done::Ok) || self.failed {
            // Nothing was made, so the same csa_sequence may run again.
            self.remove_session(ctx, session);
            if let Some(c) = self.clients.get_mut(client) {
                c.create = previous_phase(serial);
            }
            let status = if self.failed {
                Status::Io
            } else {
                Status::Delay
            };
            return Next::fail(status);
        }
        if let Some(c) = self.clients.get_mut(client) {
            c.confirmed = true;
            c.renewed = ctx.now;
            c.record = self.book.confirm(&c.owner, c.verifier, &c.principal);
        }
        if let Some(old) = replaces {
            self.unpin(key);
            self.drop_state(ctx, old);
        }
        Next::Done(self.open_session(client, serial, session))
    }

    /// The request's own SEQUENCE client is being removed by it.
    fn unpin(&mut self, key: Key) {
        if let Some(req) = self.requests.get_mut(key) {
            req.pinned = None;
        }
    }
}
