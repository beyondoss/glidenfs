//! An admitted request. The server runs its COMPOUND; State runs one
//! operation of it at a time and holds nothing between two.

use super::client::NewClient;
use super::create::NewSession;
use super::{Busy, Sequence};
use crate::bounded::Weigh;
use crate::files::Built;
use crate::holding::Wanted;
use crate::op::{Op, StateId};
use crate::plan::{Done, Owner, Plan, Ticket, Turn, Work};
use crate::reply::{Res, Status};
use crate::reserve::{Claim, Resource};
use crate::state::{Ctx, State};
use crate::types::{Caller, ClientId, Conn, Key, RequestId, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::admission::Principal;
use glidenfs_kernels::commit::Target;

/// Where the current operation is.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Stage<T: Types> {
    /// Nothing done.
    Start,
    /// Lookup running, nothing held.
    Looking,
    /// Looked up, waiting to reserve.
    Found([Option<T::Object>; 2]),
    /// Reserved, looking again.
    Relooking([Option<T::Object>; 2]),
    /// Reserved, building privately.
    Building,
    /// Reserved, giving the built object its name.
    Publishing(Built<T>),
    /// Reserved, removing what was built, with the status to answer.
    Discarding(Status),
    /// Reserved, effect running.
    Applying([Option<T::Object>; 2]),
    /// Reserved, the write is running: durably or not, and whether its plan
    /// opens the witness.
    Writing {
        sync: bool,
        opens: bool,
    },
    /// Reserved, taking it back: `made` is the object that goes with the name.
    Undoing {
        made: Option<T::Object>,
    },
    /// Waiting for a client's loss to reach the disk.
    AwaitRecord,
    /// COMMIT waiting for the running flush.
    CommitWait(Target),
    /// COMMIT's own flush running with this witness, nothing held.
    Flushing(Option<T::Fd>),
    Confirming {
        client: ClientId,
        session: SessionId,
        replaces: Option<ClientId>,
    },
    Forgetting(ClientId),
    /// Its plan ran and it waits for the other lock.
    #[cfg(feature = "mut_two_lock_orders")]
    SecondLock,
}

impl<T: Types> Stage<T> {
    /// No plan is running for it.
    pub(crate) fn waiting(&self) -> bool {
        #[cfg(feature = "mut_two_lock_orders")]
        if matches!(self, Stage::SecondLock) {
            return true;
        }
        matches!(
            self,
            Stage::Start | Stage::Found(_) | Stage::AwaitRecord | Stage::CommitWait(_)
        )
    }
}

/// What an operation does next.
pub(crate) enum Next<T: Types> {
    /// It has a result.
    Done(Res<T>),
    /// Run work, then be in this stage.
    Run(Stage<T>, Work<T>),
    /// Carry on at once in this stage.
    Again(Stage<T>),
    /// It is queued for something.
    Wait,
}

impl<T: Types> Next<T> {
    pub(crate) fn fail(status: Status) -> Self {
        Next::Done(Res::Failed(status))
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Request<T: Types> {
    pub conn: Conn,
    pub caller: Caller,
    pub sequence: Option<Sequence>,
    /// The operations of the COMPOUND, SEQUENCE included.
    pub count: u32,
    /// The operation running or parked.
    pub op: Option<Op<T>>,
    pub stage: Stage<T>,
    /// Restarts of this operation's look, reserve, look again.
    pub restarts: u8,
    /// What it holds, and what it is queued for.
    pub holds: Vec<Claim<T>>,
    pub queued: Vec<Claim<T>>,
    /// The bytes charged in the stateid table for this operation.
    pub charged: Option<usize>,
    /// A handle is charged for what this operation will make.
    pub node_charged: bool,
    /// The client whose lease this request keeps.
    pub pinned: Option<ClientId>,
    /// The current operation made its client eligible to reclaim, before
    /// its first new state.
    pub promoted: bool,
}

impl<T: Types> Weigh for Request<T> {
    /// Set for a request without SEQUENCE, to count them.
    type By = ();
    fn by(&self) -> [Option<()>; 2] {
        [self.sequence.is_none().then_some(()), None]
    }
    fn weight(&self) -> usize {
        size_of::<Self>()
    }
}

impl<T: Types> State<T> {
    /// The client of the request's session.
    pub(crate) fn client_of(&self, key: Key) -> Option<ClientId> {
        self.requests.get(key)?.pinned
    }

    /// Who the tables are charged for what this request takes: its client's
    /// principal, whichever principal sent it. Fixed at admission, so that a
    /// charge and its refund name one principal.
    pub(crate) fn payer(&self, key: Key) -> Option<Principal> {
        self.requests.owner(key).cloned()
    }

    pub(crate) fn current(&self, key: Key) -> Option<T::Object> {
        self.requests.get(key)?.op.as_ref()?.file()
    }

    /// The request `id` still names, if it was not answered since.
    fn live_request(&self, id: RequestId) -> Option<&Request<T>> {
        let req = self.requests.get(id.key)?;
        (req.sequence.map_or(0, |s| s.serial) == id.serial).then_some(req)
    }

    pub(crate) fn begin(&mut self, ctx: &mut Ctx<T>, id: RequestId, op: Op<T>) {
        if self.live_request(id).is_none_or(|r| r.op.is_some()) {
            debug_assert!(false, "one operation of a request at a time");
            return;
        }
        if let Some(req) = self.requests.get_mut(id.key) {
            req.op = Some(op);
        }
        self.advance(ctx, id.key);
    }

    fn id_of(&self, key: Key) -> RequestId {
        let serial = self.requests.get(key).and_then(|r| r.sequence);
        RequestId {
            key,
            serial: serial.map_or(0, |s| s.serial),
        }
    }

    /// Move an operation as far as it can go without a result it does not
    /// have.
    pub(crate) fn advance(&mut self, ctx: &mut Ctx<T>, key: Key) {
        loop {
            let Some(req) = self.requests.get(key) else {
                return;
            };
            if req.op.is_none() || !req.stage.waiting() {
                return;
            }
            let next = if self.failed && needs_disk(req.op.as_ref()) {
                Next::fail(Status::Io)
            } else {
                match req.stage.clone() {
                    Stage::Start => self.start(ctx, key),
                    Stage::Found(found) => self.reserve(ctx, key, found),
                    Stage::AwaitRecord => self.awaited(key),
                    Stage::CommitWait(target) => self.commit(ctx, key, target),
                    #[cfg(feature = "mut_two_lock_orders")]
                    Stage::SecondLock if self.second_lock(ctx, key) => Next::fail(Status::Delay),
                    _ => return,
                }
            };
            if !self.apply(ctx, key, next) {
                return;
            }
        }
    }

    /// Returns whether the request can carry on at once.
    pub(crate) fn apply(&mut self, ctx: &mut Ctx<T>, key: Key, next: Next<T>) -> bool {
        match next {
            Next::Done(res) => {
                self.settle(ctx, key, res);
                false
            }
            Next::Run(stage, work) => {
                let id = self.id_of(key);
                self.stage(key, stage);
                let ticket = Ticket(Owner::Request(id));
                ctx.turn(id, Turn::Run(Plan { ticket, work }));
                false
            }
            Next::Again(stage) => {
                self.stage(key, stage);
                true
            }
            Next::Wait => false,
        }
    }

    pub(crate) fn stage(&mut self, key: Key, stage: Stage<T>) {
        if let Some(req) = self.requests.get_mut(key) {
            req.stage = stage;
        }
    }

    fn start(&mut self, ctx: &mut Ctx<T>, key: Key) -> Next<T> {
        let Some(req) = self.requests.get(key) else {
            return Next::Wait;
        };
        let Some(op) = req.op.clone() else {
            return Next::Wait;
        };
        let bare = req.sequence.is_none();
        let alone = req.count == 1;
        // RFC 8881 §18.46.3: without SEQUENCE only a session operation may
        // come (§§18.34.3, 18.35.3, 18.37.3, 18.50.3).
        if bare && !sessionless(&op) {
            return Next::fail(Status::OpNotInSession);
        }
        match op {
            op @ (Op::ExchangeId { .. }
            | Op::CreateSession { .. }
            | Op::DestroySession { .. }
            | Op::BindConn { .. }
            | Op::BackchannelCtl { .. }
            | Op::DestroyClientId { .. }) => self.start_session(ctx, key, op, bare && alone),
            // §8.4.2.1: an open not yet reclaimed could forbid these.
            Op::Remove { .. } | Op::Rename { .. }
                if self.book.waiting() && !cfg!(feature = "mut_grace_open_only") =>
            {
                Next::fail(Status::Grace)
            }
            Op::Link { .. } | Op::SetAttr { size: false, .. }
                if self.book.waiting() && !cfg!(feature = "mut_attrs_in_grace") =>
            {
                Next::fail(Status::Grace)
            }
            op @ (Op::Open { .. } | Op::Remove { .. } | Op::Rename { .. }) => {
                match self.look(&op) {
                    Ok(work) => Next::Run(Stage::Looking, work),
                    Err(status) => Next::fail(status),
                }
            }
            // These reserve before they look at anything.
            Op::Create { .. } | Op::Link { .. } => Next::Again(Stage::Found([None, None])),
            Op::OpenFh {
                file: _,
                owner,
                share,
                reclaim,
            } => self.open_by_handle(ctx, key, &owner, share, reclaim),
            Op::Close { stateid, .. } => self.close(ctx, key, stateid),
            Op::Downgrade { stateid, share, .. } => self.downgrade(key, stateid, share),
            op @ (Op::Lock { .. } | Op::LockTest { .. } | Op::Unlock { .. }) => {
                self.start_lock(ctx, key, op)
            }
            Op::FreeStateid { stateid } => self.free_stateid(ctx, key, stateid),
            Op::TestStateid { stateids } => self.test_stateids(key, &stateids),
            Op::ReclaimComplete => self.reclaim_complete(ctx, key),
            Op::Read { stateid, .. } => self.read(ctx, key, stateid),
            Op::List { dir } => self.list(ctx, key, dir),
            Op::Write {
                stateid, stable, ..
            } => self.write(ctx, key, stateid, stable),
            Op::SetAttr { stateid, size, .. } => self.set_attr(ctx, key, stateid, size),
            Op::Commit { .. } => self.observe(key),
        }
    }

    /// The session operations. `lone`: without SEQUENCE and alone.
    fn start_session(&mut self, ctx: &mut Ctx<T>, key: Key, op: Op<T>, lone: bool) -> Next<T> {
        match op {
            Op::ExchangeId {
                owner,
                verifier,
                update,
                machine,
                fresh,
            } => {
                let new = NewClient {
                    owner: &owner,
                    verifier,
                    update,
                    machine,
                    fresh,
                };
                self.exchange(ctx, key, new)
            }
            Op::CreateSession {
                client,
                serial,
                fore,
                back,
                backchannel,
                callback,
                fresh,
            } => {
                let new = NewSession {
                    client,
                    serial,
                    fore,
                    back,
                    backchannel,
                    callback,
                    fresh,
                };
                self.create_session(ctx, key, new)
            }
            Op::DestroySession { session, last } => self.destroy_session(ctx, key, session, last),
            Op::BindConn {
                session,
                backchannel,
            } if lone => self.bind_conn(key, session, backchannel),
            Op::BindConn { .. } => Next::fail(Status::NotOnlyOp),
            Op::BackchannelCtl { callback } => self.backchannel_ctl(key, callback),
            Op::DestroyClientId { client } => self.destroy_client(ctx, key, client),
            _ => Next::fail(Status::ServerFault),
        }
    }

    fn start_lock(&mut self, ctx: &mut Ctx<T>, key: Key, op: Op<T>) -> Next<T> {
        match op {
            Op::Lock {
                file: _,
                locker,
                offset,
                length,
                write,
                reclaim,
            } => {
                let wanted = Wanted {
                    locker: &locker,
                    offset,
                    length,
                    write,
                    reclaim,
                };
                self.lock(ctx, key, wanted)
            }
            Op::LockTest {
                file: _,
                owner,
                offset,
                length,
                write,
            } => {
                let locker = crate::op::Locker::New {
                    open: StateId::ANONYMOUS,
                    owner,
                };
                let wanted = Wanted {
                    locker: &locker,
                    offset,
                    length,
                    write,
                    reclaim: false,
                };
                self.lock_test(ctx, key, wanted)
            }
            Op::Unlock {
                stateid,
                offset,
                length,
                ..
            } => self.unlock(key, stateid, offset, length),
            _ => Next::fail(Status::ServerFault),
        }
    }

    fn awaited(&mut self, key: Key) -> Next<T> {
        let Some(req) = self.requests.get(key) else {
            return Next::Wait;
        };
        let recording = req.queued.iter().any(|claim| match claim.resource {
            Resource::Record(client) => self
                .clients
                .get(client)
                .is_some_and(|c| matches!(c.busy, Some(Busy::Writing(_)))),
            _ => false,
        });
        if recording {
            return Next::Wait;
        }
        self.unqueue(key);
        Next::Again(Stage::Start)
    }

    /// Leave every queue without holding anything.
    pub(crate) fn unqueue(&mut self, key: Key) {
        if let Some(req) = self.requests.get_mut(key) {
            let queued = core::mem::take(&mut req.queued);
            let _woken = self.reserved.leave(key, &queued);
        }
    }

    /// Give back everything the current operation holds or waits for.
    pub(crate) fn release(&mut self, ctx: &mut Ctx<T>, key: Key) {
        let payer = self.payer(key);
        let Some(req) = self.requests.get_mut(key) else {
            return;
        };
        let holds = core::mem::take(&mut req.holds);
        let queued = core::mem::take(&mut req.queued);
        let charged = core::mem::take(&mut req.charged);
        let node = core::mem::take(&mut req.node_charged);
        if let Some(principal) = payer {
            if let Some(bytes) = charged {
                self.states.refund(&principal, bytes);
            }
            if node {
                self.refund_node(&principal);
            }
        }
        ctx.wake(self.reserved.release(key, &holds));
        for claim in &holds {
            if let Resource::Object(object) = claim.resource {
                // A change that failed leaves nothing for the next one.
                if claim.exclusive
                    && let Some(node) = self.nodes.get_mut(object)
                {
                    node.before = None;
                }
                self.reap(&mut ctx.out, object);
            }
        }
        ctx.wake(self.reserved.leave(key, &queued));
    }

    /// The current operation has its result.
    pub(crate) fn settle(&mut self, ctx: &mut Ctx<T>, key: Key, res: Res<T>) {
        #[cfg(not(feature = "mut_hold_across_ops"))]
        self.release(ctx, key);
        let id = self.id_of(key);
        let Some(req) = self.requests.get_mut(key) else {
            return;
        };
        let promoted = core::mem::take(&mut req.promoted);
        req.op = None;
        req.stage = Stage::Start;
        req.restarts = 0;
        if promoted && res.failed() && !cfg!(feature = "mut_no_demote") {
            self.demote(ctx, key);
        }
        ctx.turn(id, Turn::Done(res));
    }

    /// Record a request's reply in its slot, once.
    pub(crate) fn answered(&mut self, ctx: &mut Ctx<T>, id: RequestId, reply: Option<T::Reply>) {
        let key = id.key;
        if self.live_request(id).is_none() {
            ctx.out.replies.extend(reply);
            return;
        }
        self.release(ctx, key);
        let Some(req) = self.requests.remove(key) else {
            return;
        };
        // Faulty: keep the slot and the lease, as a server does that sends
        // before it releases.
        let held = cfg!(feature = "mut_answer_before_release");
        if !held && let Some(c) = req.pinned.and_then(|id| self.clients.get_mut(id)) {
            c.running = c.running.saturating_sub(1);
            c.renewed = ctx.now;
        }
        // The session is gone when this request destroyed it.
        let unkept = match (key, req.sequence) {
            (Key::Slot(session, slot), Some(seq)) if !held => {
                match self.sessions.get_mut(session) {
                    Some(s) => s.record(slot, seq.serial, seq.cache, req.count, reply),
                    None => reply,
                }
            }
            _ => reply,
        };
        ctx.out.replies.extend(unkept);
    }

    /// RFC 8881 §15.1.1.3: "The client should wait and then try the request
    /// with a new slot and sequence value." Only an operation with no plan
    /// running can be given up.
    pub(crate) fn expire_wait(&mut self, ctx: &mut Ctx<T>, id: RequestId) {
        if self.live_request(id).is_some_and(|r| {
            r.op.is_some() && (r.stage.waiting() || cfg!(feature = "mut_timeout_takes_running"))
        }) {
            // Faulty: give up the operation and keep its place in the queues.
            #[cfg(feature = "mut_withdraw_keeps_place")]
            if let Some(req) = self.requests.get_mut(id.key) {
                req.queued.clear();
            }
            self.settle(ctx, id.key, Res::Failed(Status::Delay));
        }
    }

    /// A finished effect of an operation that holds what `found` names.
    fn effect_done(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        found: [Option<T::Object>; 2],
        done: Done<T>,
    ) -> Next<T> {
        #[cfg(feature = "mut_two_lock_orders")]
        if matches!(self.op(key), Some(Op::OpenFh { .. } | Op::SetAttr { .. }))
            && !self.second_lock(ctx, key)
        {
            return Next::Wait;
        }
        match self.op(key) {
            // A listing changes nothing, so a fenced export still serves it.
            Some(Op::List { .. }) => {
                return Next::Done(match done {
                    Done::Ok => Res::Ok,
                    Done::Refused(status) => Res::Failed(status),
                    _ => Res::Failed(Status::Io),
                });
            }
            Some(Op::Read { .. }) => {}
            Some(Op::SetAttr { object, size, .. }) => {
                // A part may have applied, so the value moves either way.
                if !matches!(done, Done::Refused(_) | Done::Err) {
                    self.bump(ctx, object);
                }
                // A truncate that failed part way destroyed something.
                if size && matches!(done, Done::Late) {
                    self.fence(ctx);
                }
            }
            _ => return self.applied(ctx, key, found, done),
        }
        match done {
            Done::Ok if !self.failed => Next::Done(Res::Ok),
            Done::Refused(status) => Next::fail(status),
            _ => Next::fail(Status::Io),
        }
    }

    pub(crate) fn settle_plan(&mut self, ctx: &mut Ctx<T>, owner: Owner, done: Done<T>) {
        // Whatever ran it, a failed flush fences the export in this step.
        #[cfg(not(feature = "mut_success_after_failed_flush"))]
        if matches!(done, Done::FlushFailed) {
            self.fence(ctx);
        }
        let id = match owner {
            Owner::Client(client) => return self.client_finished(ctx, client, done),
            Owner::Grace(record) => return self.expired(ctx, record, done),
            Owner::Request(id) => id,
        };
        // A ticket from before a restart names no request.
        let Some(req) = self.live_request(id) else {
            return;
        };
        let (key, stage) = (id.key, req.stage.clone());
        let next = match (stage, done) {
            (Stage::Looking, Done::Found(found)) => {
                // The first look only says what to reserve.
                let seen = found.map(|e| {
                    e.map(|e| {
                        ctx.out.retired.push(e.fd);
                        e.object
                    })
                });
                Next::Again(Stage::Found(seen))
            }
            (Stage::Relooking(first), Done::Found(second)) => {
                self.relooked(ctx, key, first, second)
            }
            (Stage::Building, done) => self.built(ctx, key, done),
            (Stage::Publishing(built), done) => self.published(ctx, key, built, done),
            (Stage::Discarding(status), _) => Next::fail(status),
            (Stage::Applying(found), done) => self.effect_done(ctx, key, found, done),
            (Stage::Writing { sync, opens }, done) => self.wrote(ctx, key, (sync, opens), done),
            (Stage::Undoing { made }, done) => self.undone(ctx, key, made, done),
            (Stage::Flushing(witness), done) => self.flushed(ctx, key, witness, done),
            (
                Stage::Confirming {
                    client,
                    session,
                    replaces,
                },
                done,
            ) => self.confirmed(ctx, key, client, session, replaces, done),
            (Stage::Forgetting(client), done) => self.forgotten(ctx, key, client, done),
            (Stage::Looking | Stage::Relooking(_), Done::Refused(status)) => Next::fail(status),
            // A look that found nothing to report.
            (Stage::Looking | Stage::Relooking(_), _) => Next::fail(Status::Io),
            // No plan runs for a waiting request.
            (Stage::Start | Stage::Found(_) | Stage::AwaitRecord | Stage::CommitWait(_), _) => {
                return;
            }
            #[cfg(feature = "mut_two_lock_orders")]
            (Stage::SecondLock, _) => return,
        };
        if self.apply(ctx, key, next) {
            self.advance(ctx, key);
        }
    }
}

/// Whether the operation may come without SEQUENCE.
fn sessionless<T: Types>(op: &Op<T>) -> bool {
    matches!(
        op,
        Op::ExchangeId { .. }
            | Op::CreateSession { .. }
            | Op::DestroySession { .. }
            | Op::BindConn { .. }
            | Op::DestroyClientId { .. }
    )
}

/// Whether a fenced export refuses the operation.
fn needs_disk<T: Types>(op: Option<&Op<T>>) -> bool {
    matches!(
        op,
        Some(
            Op::Open { .. }
                | Op::OpenFh { .. }
                | Op::Close { .. }
                | Op::Downgrade { .. }
                | Op::Lock { .. }
                | Op::Unlock { .. }
                | Op::FreeStateid { .. }
                | Op::ReclaimComplete
                | Op::Read { .. }
                | Op::Write { .. }
                | Op::SetAttr { .. }
                | Op::Create { .. }
                | Op::Link { .. }
                | Op::Remove { .. }
                | Op::Rename { .. }
                | Op::Commit { .. }
        )
    )
}
