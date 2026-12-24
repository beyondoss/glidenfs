//! The session: made, renewed, and made again after the server lost it, with
//! the opens and locks reclaimed (RFC 8881 §§8.4.2, 18.35, 18.36, 18.51).
use super::{
    Client, ClientId, Cred, Error, Limits, OpenState, Opened, Result, Session, SessionId,
    compound::{Ops, Results},
    decide::Class,
    rpc::Conn,
    session::{Answer, Backoff, Finished, Later},
};
use crate::log;
use crate::sync::lock;
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{
    status::{COMPLETE_ALREADY, DELAY, OK},
    xdr::{Input, Output},
};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

/// EXCHGID4_FLAG_CONFIRMED_R (§18.35.3): the server still knows the client.
const CONFIRMED: u32 = 0x8000_0000;
/// The fore channel asked for: one transfer and its headers each way.
const LARGEST: u32 = (1 << 20) + 4096;
/// The longest reply kept for a retry.
const CACHED: u32 = 2048;

/// One operation in a COMPOUND of its own, without SEQUENCE, resent over a new
/// connection until it is answered.
fn bare<T>(
    client: &Client,
    code: OpCode,
    args: &[u8],
    read: impl Fn(&mut Input<'_>) -> Result<T>,
) -> Result<T> {
    let deadline = Instant::now() + client.patience;
    let mut request = Output::default();
    request.opaque(&[])?;
    request.words(&[1, 1, code.wire()]);
    request.0.extend_from_slice(args);
    loop {
        let reply = Conn::open(&client.route).and_then(|mut conn| {
            conn.send(&Cred::default(), &request.0)?;
            conn.receive()
        });
        match reply {
            Ok(reply) => {
                let mut x = Input(reply.body());
                x.word()?;
                x.opaque(usize::MAX)?;
                x.word()?;
                let mut results = Results { x };
                match results.status(code)? {
                    OK => return read(&mut results.x),
                    DELAY => {}
                    status => return Err(Error::Status { op: code, status }),
                }
            }
            Err(e) => {
                client.failed(&e);
                if Instant::now() >= deadline {
                    return Err(Error::Unreachable(Some(e)));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Client {
    pub(super) fn session(&self) -> Result<Session> {
        lock(&self.session).ok_or(Error::Unreachable(None))
    }

    /// The server no longer has session `old`. One caller does the work.
    pub(super) fn recover(&self, old: SessionId) -> Result<()> {
        let mut session = lock(&self.session);
        if session.is_some_and(|s| s.id != old) {
            return Ok(());
        }
        self.counts.recoveries.fetch_add(1, Ordering::Relaxed);
        self.establish(&mut session)
    }

    /// EXCHANGE_ID and CREATE_SESSION. A client the server does not know, or
    /// one that stopped while reclaiming, reclaims what it holds and says when
    /// it is done. `session` changes only when a new one exists, so a failure
    /// here is tried again by the next call.
    pub(super) fn establish(&self, session: &mut Option<Session>) -> Result<()> {
        // Kept requests of the old session cannot be answered any more, and
        // reclaiming needs their slots.
        self.abandon_resumed();
        let (client, sequence, confirmed) = self.exchange_id()?;
        let (id, slots) = self.create_session(client, sequence)?;
        self.slots.limit(slots);
        let unfinished = session.is_some_and(|old| old.reclaiming);
        let mut made = Session {
            client,
            id,
            slots,
            reclaiming: !confirmed || unfinished,
            limits: session.and_then(|old| old.limits),
        };
        self.store.set_session(made)?;
        if made.reclaiming {
            for open in self.store.opens() {
                self.reclaim(made, open)?;
            }
            self.complete_reclaim(made)?;
            made.reclaiming = false;
            self.store.set_session(made)?;
        }
        *session = Some(made);
        Ok(())
    }

    fn complete_reclaim(&self, session: Session) -> Result<()> {
        let answer = self.on_new_session(session, &Cred::default(), Class::Once, || {
            let mut ops = Ops::default();
            ops.op(OpCode::ReclaimComplete).word(0);
            Ok(ops)
        })?;
        match answer.results().status(OpCode::ReclaimComplete)? {
            OK | COMPLETE_ALREADY => Ok(()),
            status => Err(Error::Status {
                op: OpCode::ReclaimComplete,
                status,
            }),
        }
    }

    fn exchange_id(&self) -> Result<(ClientId, u32, bool)> {
        let mut args = Output::default();
        args.quad(self.verifier);
        args.opaque(&self.owner)?;
        // No flags, SP4_NONE, no implementation ID.
        args.words(&[0, 0, 0]);
        bare(self, OpCode::ExchangeId, &args.0, |x| {
            let (client, sequence, flags) = (x.quad()?, x.word()?, x.word()?);
            Ok((ClientId(client), sequence, flags & CONFIRMED != 0))
        })
    }

    fn create_session(&self, client: ClientId, sequence: u32) -> Result<(SessionId, u32)> {
        let slots = self.slots.count();
        let mut args = Output::default();
        args.quad(client.0);
        // Sequence; no backchannel.
        args.words(&[sequence, 0]);
        // Fore channel, then a back channel as small as is allowed: header
        // pad, request, reply, cached, operations, slots, no RDMA.
        args.words(&[0, LARGEST, LARGEST, CACHED, 16, slots, 0]);
        args.words(&[0, 4096, 4096, 0, 2, 1, 0]);
        // Callback program, one AUTH_NONE security parameter.
        args.words(&[0x4000_0000, 1, 0]);
        bare(self, OpCode::CreateSession, &args.0, |x| {
            let id = SessionId(x.fixed()?);
            x.take(2 * 4 + 5 * 4)?;
            let granted = x.word()?;
            Ok((id, granted.min(slots).max(1)))
        })
    }

    /// A call on a session still being established: it may not ask for
    /// another, so the server losing this one fails it.
    pub(super) fn on_new_session(
        &self,
        session: Session,
        cred: &Cred,
        class: Class,
        build: impl Fn() -> Result<Ops>,
    ) -> Result<Answer> {
        let mut backoff = Backoff::new(self.patience);
        loop {
            let ops = build()?;
            let slot = self.slots.wait();
            let mut pending = self.start(slot, session, ops, cred, class, None)?;
            match self.finish_waiting(&mut pending)? {
                Finished::Reply(answer) => return Ok(answer),
                Finished::Later(Later::Rebuild) => backoff.put_off(),
                Finished::Again if backoff.wait() => {}
                Finished::Again | Finished::Later(_) => return Err(Error::Later),
                Finished::Gone { .. } => return Err(Error::Unreachable(None)),
            }
        }
    }

    /// Give one open and its locks to the new server instance. What it will
    /// not take back is marked lost, loudly.
    fn reclaim(&self, session: Session, mut open: Opened) -> Result<()> {
        match open.state {
            // The server never had it.
            OpenState::Lost | OpenState::Local { .. } => return Ok(()),
            // Its OPEN was never answered, and the server that had it is gone.
            OpenState::Pending => {
                log(format_args!("open {}: dropped unanswered", open.id.0));
                self.store.drop_open(open.id);
                return Ok(());
            }
            OpenState::Open(_) => {}
        }
        match self.reclaim_open(session, &mut open) {
            Ok(()) => {
                self.store.change_open(open.id, &mut |now| {
                    now.state = open.state;
                    for owner in &mut now.locks {
                        let new = open.locks.iter().find(|l| l.owner == owner.owner);
                        owner.stateid = new.map_or(owner.stateid, |new| new.stateid);
                    }
                })?;
            }
            Err(e @ Error::Status { .. }) => {
                let why = format_args!("not reclaimed: {e}");
                self.mark_lost(open.id, why);
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Renew the lease with a SEQUENCE of its own, and say when it was sent:
    /// the lease runs from no earlier than that.
    pub fn renew(&self) -> Result<Instant> {
        let sent = Instant::now();
        self.call(&Cred::default(), || Ok(Ops::default()))?;
        Ok(sent)
    }

    /// The server's lease and transfer sizes, kept with the session.
    pub(super) fn set_limits(&self, limits: Limits) -> Result<()> {
        let mut session = lock(&self.session);
        let made = session.as_mut().ok_or(Error::Unreachable(None))?;
        made.limits = Some(limits);
        self.store.set_session(*made)?;
        Ok(())
    }
}
