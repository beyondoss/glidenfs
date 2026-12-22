//! DESTROY_SESSION, DESTROY_CLIENTID and BIND_CONN_TO_SESSION (RFC 8881
//! §§18.34, 18.37, 18.50), and removing a client.

use super::{Busy, Next, Stage};
use crate::op::Op;
use crate::plan::{Done, Work};
use crate::reply::{Res, Status};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::{Principal, same_principal},
    principal as binding,
};

/// Operation numbers the machine credential may protect (§§18.34, 18.37).
const OP_BIND_CONN_TO_SESSION: u32 = 41;
const OP_DESTROY_SESSION: u32 = 44;

impl<T: Types> State<T> {
    /// Remove a client with its sessions, opens and locks. The disk already
    /// agrees.
    /// `drop_state` for a client whose record was deleted: nothing of it is
    /// left to reclaim (§8.4.2.1).
    pub(crate) fn withdraw(&mut self, ctx: &mut Ctx<T>, client: ClientId) {
        if let Some(c) = self.clients.get(client)
            && !cfg!(feature = "mut_grace_waits_for_deleted")
        {
            self.book.withdraw(&c.owner, c.verifier);
        }
        self.drop_state(ctx, client);
    }

    pub(crate) fn drop_state(&mut self, ctx: &mut Ctx<T>, client: ClientId) {
        for id in self.of_client(client) {
            self.discard(id, &mut ctx.out);
        }
        let sessions: Vec<SessionId> = self.sessions.by(&client).collect();
        for id in sessions {
            self.remove_session(ctx, id);
        }
        self.clients.remove(client);
    }

    /// Remove a session, giving up its cached replies.
    pub(super) fn remove_session(&mut self, ctx: &mut Ctx<T>, id: SessionId) {
        if let Some(session) = self.sessions.remove(id) {
            ctx.out.ended.push(id);
            session.drain(&mut ctx.out.replies);
        }
    }

    /// RFC 8881 §18.33.3.
    pub(super) fn backchannel_ctl(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        callback: T::Callback,
    ) -> Next<T> {
        let Key::Slot(id, _) = key else {
            return Next::fail(Status::OpNotInSession);
        };
        let Some(session) = self.sessions.get_mut(id) else {
            return Next::fail(Status::BadSession);
        };
        session.callback = callback;
        self.probe(ctx, id);
        Next::Done(Res::Ok)
    }

    fn machine_allows(&self, client: ClientId, op: u32, who: &Principal) -> bool {
        self.clients.get(client).is_none_or(|c| {
            c.machine.is_none_or(|enforced| {
                binding::machine_permits(enforced, op, same_principal(&c.principal, who))
            })
        })
    }

    /// RFC 8881 §18.37.3. A session goes only when nothing runs on it, so a
    /// running request always finds its slot.
    pub(super) fn destroy_session(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        target: SessionId,
        last: bool,
    ) -> Next<T> {
        let Some(req) = self.requests.get(key) else {
            return Next::fail(Status::Inval);
        };
        let Some(session) = self.sessions.get(target).filter(|s| s.live) else {
            return Next::fail(Status::BadSession);
        };
        if !self.machine_allows(session.client, OP_DESTROY_SESSION, &req.caller.principal) {
            return Next::fail(Status::WrongCred);
        }
        let own = matches!(key, Key::Slot(id, _) if id == target);
        if own && !last {
            return Next::fail(Status::NotOnlyOp);
        }
        if !session.bound(req.conn) {
            return Next::fail(Status::ConnNotBound);
        }
        #[cfg(not(feature = "mut_destroy_while_running"))]
        if session.running() > usize::from(own) {
            return Next::fail(Status::Delay);
        }
        self.remove_session(ctx, target);
        Next::Done(Res::Ok)
    }

    /// RFC 8881 §18.34.3.
    pub(super) fn bind_conn(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        target: SessionId,
        backchannel: bool,
    ) -> Next<T> {
        let Some(req) = self.requests.get(key) else {
            return Next::fail(Status::Inval);
        };
        let Some(client) = self.sessions.get(target).map(|s| s.client) else {
            return Next::fail(Status::BadSession);
        };
        if !self.machine_allows(client, OP_BIND_CONN_TO_SESSION, &req.caller.principal) {
            return Next::fail(Status::WrongCred);
        }
        let conn = req.conn;
        if let Some(session) = self.sessions.get_mut(target) {
            session.bind(conn);
            if backchannel {
                session.back = Some(conn);
            }
        }
        self.probe(ctx, target);
        Next::Done(Res::Ok)
    }

    /// RFC 8881 §18.50.3.
    pub(super) fn destroy_client(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        target: ClientId,
    ) -> Next<T> {
        let Some(req) = self.requests.get(key) else {
            return Next::fail(Status::Inval);
        };
        let Some(c) = self.clients.get(target) else {
            return Next::fail(Status::StaleClientId);
        };
        if !binding::destroy_client(same_principal(&c.principal, &req.caller.principal)) {
            return Next::fail(Status::WrongCred);
        }
        if self.failed {
            return Next::fail(Status::Io);
        }
        if c.busy.is_some() {
            return Next::fail(Status::Delay);
        }
        if c.running > 0 || self.has_session(target) || self.has_state(target) {
            return Next::fail(Status::ClientIdBusy);
        }
        if !c.confirmed {
            self.drop_state(ctx, target);
            return Next::Done(Res::Ok);
        }
        self.forget(target)
    }

    /// Delete a confirmed record from disk, then try the operation again.
    pub(super) fn forget(&mut self, client: ClientId) -> Next<T> {
        if self.failed {
            return Next::fail(Status::Io);
        }
        let Some(c) = self.clients.get_mut(client) else {
            return Next::fail(Status::StaleClientId);
        };
        c.busy = Some(Busy::Forgetting);
        let work = Work::Record {
            client,
            owner: c.owner.clone(),
            verifier: c.verifier,
            kind: None,
        };
        Next::Run(Stage::Forgetting(client), work)
    }

    /// A request's Forget finished.
    pub(super) fn forgotten(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        client: ClientId,
        done: Done<T>,
    ) -> Next<T> {
        if !matches!(done, Done::Ok) || self.failed {
            if let Some(c) = self.clients.get_mut(client) {
                c.busy = None;
            }
            let status = if self.failed {
                Status::Io
            } else {
                Status::Delay
            };
            return Next::fail(status);
        }
        self.withdraw(ctx, client);
        let destroying = self
            .requests
            .get(key)
            .and_then(|r| r.op.as_ref())
            .is_some_and(|op| matches!(op, Op::DestroyClientId { .. }));
        if destroying {
            Next::Done(Res::Ok)
        } else {
            Next::Again(Stage::Start)
        }
    }
}
