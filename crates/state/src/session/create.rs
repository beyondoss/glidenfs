//! CREATE_SESSION, which confirms the client (RFC 8881 §18.36).

use super::{Busy, Next, Session, Stage};
use crate::op::MAX_OPS;
use crate::plan::{Done, Work};
use crate::reply::{Res, Status};
use crate::room::Room;
use crate::state::{CACHED_REPLY, Ctx, SLOTS, State};
use crate::types::{Channel, ClientId, Key, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::same_principal,
    principal as binding,
    session_replay::{Phase, Retry, Verdict, decide, finished, started},
};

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
        let Some(record) = self.clients.get(client) else {
            return Next::fail(Status::StaleClientId);
        };
        // §18.36.4 phase 3: decided before the reply cache, so another
        // principal can neither confirm the record nor read a session ID.
        if !binding::create_session(same_principal(&record.principal, &who)) {
            return Next::fail(Status::ClidInUse);
        }
        let same = Retry {
            request: true,
            caller: true,
        };
        match decide(record.create, serial, same) {
            Verdict::Run => {}
            Verdict::Replay => {
                let cached = record.created.clone();
                // §2.10.3.1: the connection that carried the request is
                // associated with the session, a retransmission's too.
                if let Some(Res::Session { session, .. }) = &cached
                    && !cfg!(feature = "mut_replay_unbound")
                    && let Some(session) = self.sessions.get_mut(*session)
                {
                    session.bind(conn);
                }
                return Next::Done(cached.unwrap_or(Res::Failed(Status::SeqMisordered)));
            }
            Verdict::Delay => return Next::fail(Status::Delay),
            _ => return Next::fail(Status::SeqMisordered),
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
                #[cfg(not(feature = "mut_callback_refusal_uncached"))]
                self.finish_create(client, serial, res.clone());
                return Next::Done(res);
            }
        };
        let Some(record) = self.clients.get(client) else {
            return Next::fail(Status::StaleClientId);
        };
        if record.busy.is_some() || fore.slots == 0 {
            let status = if fore.slots == 0 {
                Status::Inval
            } else {
                Status::Delay
            };
            return Next::fail(status);
        }
        let confirmed = record.confirmed;
        let (owner, verifier) = (record.owner.clone(), record.verifier);
        let replaces = self
            .record_of(&record.owner, true)
            .filter(|id| *id != client);
        let pinned = replaces
            .and_then(|id| self.clients.get(id))
            .is_some_and(|c| {
                #[cfg(feature = "mut_replace_while_running")]
                return c.busy.is_some();
                #[allow(unreachable_code)]
                {
                    c.busy.is_some() || c.running > u32::from(own == replaces)
                }
            });
        if pinned {
            return Next::fail(Status::Delay);
        }
        if self.sessions.get(fresh).is_some() {
            return Next::fail(Status::Delay);
        }
        // Room first: the session is charged before the disk changes.
        // §18.36.3: only downwards.
        let fore = Channel {
            slots: fore.slots.min(SLOTS),
            ops: fore.ops.min(MAX_OPS),
            cached: fore.cached.min(CACHED_REPLY),
            ..fore
        };
        let session = Session::new(client, (fore, back), callback, conn, backchannel);
        // A restarted client's new session takes the room of the old one's.
        // They go before the record is written, not after: the write can only
        // succeed or leave the disk unknown, and that fences the export.
        if let Some(old) = replaces
            && !cfg!(feature = "mut_no_replaced_room")
        {
            let held: Vec<SessionId> = self.sessions.by(&old).collect();
            if !self.sessions.fits(&who, 1, session.bytes())
                && self
                    .sessions
                    .fits_without(&who, session.bytes(), held.iter().copied())
            {
                for id in held {
                    self.remove_session(ctx, id);
                }
            }
        }
        if !self.sessions.fits(&who, 1, session.bytes())
            && let Some(next) = self.make_room(ctx, key, Room::Sessions)
        {
            return next;
        }
        if self.sessions.insert(fresh, &who, session).is_err() {
            let res = Res::Failed(Status::NoSpace);
            self.finish_create(client, serial, res.clone());
            return Next::Done(res);
        }
        if confirmed {
            return Next::Done(self.open_session(ctx, client, serial, fresh));
        }
        if let Some(c) = self.clients.get_mut(client) {
            c.busy = Some(Busy::Confirming);
            c.create = started(serial);
        }
        if let Some(c) = replaces.and_then(|id| self.clients.get_mut(id)) {
            c.busy = Some(Busy::Confirming);
        }
        let stage = Stage::Confirming {
            client,
            session: fresh,
            replaces,
        };
        let work = Work::Confirm {
            client,
            owner,
            verifier,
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

    fn open_session(
        &mut self,
        ctx: &mut Ctx<T>,
        client: ClientId,
        serial: u32,
        id: SessionId,
    ) -> Res<T> {
        let (mut fore, mut back) = (Channel::default(), Channel::default());
        let mut backchannel = false;
        if let Some(session) = self.sessions.get_mut(id) {
            session.live = true;
            (fore, back) = (session.fore, session.back_channel);
            backchannel = session.back.is_some();
        }
        self.probe(ctx, id);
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
            c.record = self.book.confirm(&c.owner, c.verifier);
        }
        if let Some(old) = replaces {
            self.unpin(key);
            self.drop_state(ctx, old);
        }
        Next::Done(self.open_session(ctx, client, serial, session))
    }

    /// The request's own SEQUENCE client is being removed by it.
    fn unpin(&mut self, key: Key) {
        if let Some(req) = self.requests.get_mut(key) {
            req.pinned = None;
        }
    }
}
