//! The session: made, renewed, and made again after the server lost it, with
//! the opens and locks reclaimed (RFC 8881 §§8.4.2, 18.35, 18.36, 18.51).
use super::{
    Client, Cred, Error, Opened, Result, Session,
    compound::{Ops, Results},
    decide::Class,
    rpc::Conn,
    session::{Answer, Finished, Take},
    tracing_line,
};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{
    status::{COMPLETE_ALREADY, DELAY, OK},
    xdr::{Input, Output, Status},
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
                    DELAY if Instant::now() < deadline => {}
                    status => return Err(Error::Status(status)),
                }
            }
            Err(e) => {
                client.failed(&e);
                if Instant::now() >= deadline {
                    return Err(Error::Unreachable);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Client {
    pub(super) fn session(&self) -> Result<Session> {
        self.session
            .lock()
            .map_err(|_| Error::Poisoned)?
            .ok_or(Error::Unreachable)
    }

    /// The server no longer has session `old`. One caller does the work.
    pub(super) fn recover(&self, old: [u8; 16]) -> Result<()> {
        let mut session = self.session.lock().map_err(|_| Error::Poisoned)?;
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
        let (client, sequence, confirmed) = self.exchange_id()?;
        let (id, slots) = self.create_session(client, sequence)?;
        self.slots.limit(slots);
        let unfinished = session.is_some_and(|old| old.reclaiming);
        let mut made = Session {
            client,
            id,
            slots,
            reclaiming: !confirmed || unfinished,
        };
        self.store.set_session(made);
        if made.reclaiming {
            for open in self.store.opens() {
                self.reclaim(made, open)?;
            }
            self.complete_reclaim(made)?;
            made.reclaiming = false;
            self.store.set_session(made);
        }
        *session = Some(made);
        Ok(())
    }

    fn complete_reclaim(&self, session: Session) -> Result<()> {
        let answer = self.on_new_session(session, &Cred::default(), || {
            let mut ops = Ops::default();
            ops.op(OpCode::ReclaimComplete).word(0);
            Ok(ops)
        })?;
        match answer.results().status(OpCode::ReclaimComplete)? {
            OK | COMPLETE_ALREADY => Ok(()),
            status => Err(Error::Status(status)),
        }
    }

    fn exchange_id(&self) -> Result<(u64, u32, bool)> {
        let mut args = Output::default();
        args.quad(self.verifier);
        args.opaque(&self.owner)?;
        // No flags, SP4_NONE, no implementation ID.
        args.words(&[0, 0, 0]);
        bare(self, OpCode::ExchangeId, &args.0, |x| {
            let (client, sequence, flags) = (x.quad()?, x.word()?, x.word()?);
            Ok((client, sequence, flags & CONFIRMED != 0))
        })
    }

    fn create_session(&self, client: u64, sequence: u32) -> Result<([u8; 16], u32)> {
        let slots = self.slots.count();
        let mut args = Output::default();
        args.quad(client);
        // Sequence; no backchannel.
        args.words(&[sequence, 0]);
        // Fore channel, then a back channel as small as is allowed: header
        // pad, request, reply, cached, operations, slots, no RDMA.
        args.words(&[0, LARGEST, LARGEST, CACHED, 16, slots, 0]);
        args.words(&[0, 4096, 4096, 0, 2, 1, 0]);
        // Callback program, one AUTH_NONE security parameter.
        args.words(&[0x4000_0000, 1, 0]);
        bare(self, OpCode::CreateSession, &args.0, |x| {
            let id = x.fixed()?;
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
        build: impl Fn() -> Result<Ops>,
    ) -> Result<Answer> {
        let deadline = Instant::now() + self.patience;
        loop {
            let ops = build()?;
            let Some(pending) = self.start(session, &ops, cred, Class::Once, Take::Wait)? else {
                return Err(Error::Protocol("no slot"));
            };
            match self.finish(pending)? {
                Finished::Reply(answer) => return Ok(answer),
                Finished::Again if Instant::now() < deadline => {}
                Finished::Again | Finished::Gone { .. } => return Err(Error::Unreachable),
            }
        }
    }

    /// Give one open and its locks to the new server instance. What it will
    /// not take back is marked lost, loudly.
    fn reclaim(&self, session: Session, mut open: Opened) -> Result<()> {
        if open.lost {
            return Ok(());
        }
        match self.reclaim_open(session, &mut open) {
            Ok(()) => {}
            Err(Error::Status(Status(status))) => {
                open.lost = true;
                self.counts.lost.fetch_add(1, Ordering::Relaxed);
                tracing_line(format_args!("lost an open or its lock: nfsstat4 {status}"));
            }
            Err(e) => return Err(e),
        }
        self.store.set_open(open);
        Ok(())
    }

    /// Renew the lease with a SEQUENCE of its own, and say when it was sent:
    /// the lease runs from no earlier than that.
    pub fn renew(&self) -> Result<Instant> {
        let sent = Instant::now();
        self.call(&Cred::default(), Class::Repeatable, || Ok(Ops::default()))?;
        Ok(sent)
    }
}
