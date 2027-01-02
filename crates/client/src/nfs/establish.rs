//! The session: made, renewed, and made again after the server lost it, with
//! the opens and locks reclaimed (RFC 8881 §§8.4.2, 18.35, 18.36, 18.51).
use super::{
    Client, ClientId, Cred, Error, Limits, OpenState, Opened, Reclaim, Result, Session, SessionId,
    Unique,
    compound::{Ops, Results},
    conn::Call,
    counted,
    local::Made,
    session::{Answer, Backoff, Finished, Patience},
};
use crate::log;
use crate::sync::lock;
use crate::{fuse::On, wait};
use glidenfs_kernels::client_call::Class;
use glidenfs_kernels::{
    opcode::OpCode,
    reopen::{Refused, refused_at},
};
use glidenfs_wire::{
    status::{BAD_SESSION, COMPLETE_ALREADY, DELAY, OK, STALE_CLIENT},
    xdr::{Input, Output, Status},
};
use std::{
    ops::Deref,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

/// EXCHGID4_FLAG_CONFIRMED_R (§18.35.3): the server still knows the client.
const CONFIRMED: u32 = 0x8000_0000;
/// The fore channel asked for: one transfer and its headers each way.
const LARGEST: u32 = (1 << 20) + 4096;
/// The longest a call waits for the platform's word.
const UNWORDED: Duration = Duration::from_secs(10);
/// When to look again while the lease time is not read yet.
const UNREAD: Duration = Duration::from_secs(1);
/// The longest reply kept for a retry.
const CACHED: u32 = 2048;

/// A session every open and lock is given to: what a program's requests go on.
/// Only this file makes one, or a [`Half`].
#[derive(Clone, Copy)]
pub(super) struct Whole(Session);

/// A session that may still be short of opens and locks: what reclaiming them
/// is sent on. A whole one serves too. Nothing is sent on a bare [`Session`].
#[derive(Clone, Copy)]
pub(super) struct Half(Session);

impl Whole {
    /// `session`, if nothing is left to reclaim under it.
    pub(super) fn of(session: Session) -> Option<Self> {
        (session.reclaim == Reclaim::Done).then_some(Self(session))
    }
}

impl From<Whole> for Half {
    fn from(whole: Whole) -> Self {
        Self(whole.0)
    }
}

impl Deref for Whole {
    type Target = Session;

    fn deref(&self) -> &Session {
        &self.0
    }
}

impl Deref for Half {
    type Target = Session;

    fn deref(&self) -> &Session {
        &self.0
    }
}

/// Whether the server that was being told of this client is no longer there:
/// the client or the session it gave means nothing to the one that answers.
fn went_away(e: &Error) -> bool {
    matches!(
        e,
        Error::Status {
            op: OpCode::CreateSession,
            status: STALE_CLIENT,
        } | Error::Status {
            op: OpCode::Sequence,
            status: BAD_SESSION,
        }
    )
}

/// One operation in a COMPOUND of its own, without SEQUENCE, resent over a new
/// connection until it is answered.
fn bare<T>(
    client: &Client,
    code: OpCode,
    args: &[u8],
    read: impl Fn(&mut Input<'_>) -> Result<T>,
) -> Result<T> {
    let mut patience = Patience::new(client.patience);
    let mut waits = None;
    let mut request = Output::default();
    request.opaque(&[])?;
    request.words(&[1, 1, code.wire()]);
    request.0.extend_from_slice(args);
    loop {
        if client.stops() {
            return Err(Error::Unreachable(None));
        }
        let reply = client
            .channel
            .send(&Cred::default(), &request.0)
            .and_then(Call::receive);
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
            Err(lost) => {
                client.failed(&lost);
                if patience.out() {
                    return Err(Error::Unreachable(Some(lost.error)));
                }
            }
        }
        waits
            .get_or_insert_with(|| wait::on(On::Session))
            .sleep(Duration::from_millis(100));
    }
}

impl Client {
    /// The session a call is made under. While the platform's word is out
    /// there is none to use: it may be another machine's.
    pub(super) fn session(&self) -> Result<Whole> {
        if !self.worded() {
            return Err(Error::Unreachable(None));
        }
        self.current()
    }

    /// Wait while the platform's word is out. False: it did not come.
    pub(super) fn worded(&self) -> bool {
        self.worded_unless(|| false)
    }

    /// The same for a call that has its session, which may be one being made:
    /// that this machine is a copy is said only once whoever makes one stops.
    pub(super) fn worded_or_stopped(&self) -> bool {
        self.worded_unless(|| self.stops())
    }

    fn worded_unless(&self, enough: impl Fn() -> bool) -> bool {
        let held = Instant::now();
        let mut waits = None;
        while self.unworded.get().is_some_and(|unworded| unworded()) {
            // The link takes itself for a copy well within this.
            if enough() || held.elapsed() > UNWORDED {
                return false;
            }
            waits
                .get_or_insert_with(|| wait::on(On::PlatformWord))
                .sleep(Duration::from_millis(10));
        }
        true
    }

    /// Whether `session` is that of the machine this one is a copy of.
    pub(super) fn disowned(&self, session: SessionId) -> bool {
        self.stops() || lock(&self.disowned).contains(&session)
    }

    /// Whether a session being made is to be left where it is: it is the
    /// original's, and [`Client::copied`] waits for it.
    fn stops(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Run `f` with the session held, and again if a copy stopped it: the
    /// session it then finds is one to begin again from.
    fn holding<T>(&self, f: impl Fn(&mut Option<Session>) -> Result<T>) -> Result<T> {
        loop {
            let mut session = wait::lock(&self.session, On::Session);
            let done = f(&mut session);
            // Looked at before the lock goes: until then it cannot be over.
            if done.is_ok() || !self.stops() {
                return done;
            }
            drop(session);
            while self.stops() {
                wait::on(On::Session).sleep(Duration::from_millis(1));
            }
        }
    }

    /// The session kept, made anew if it is not this client's to use.
    pub(super) fn current(&self) -> Result<Whole> {
        self.holding(|session| {
            self.finish_half(session)?;
            session.and_then(Whole::of).ok_or(Error::Unreachable(None))
        })
    }

    /// Finish the session held, if it is not whole.
    fn finish_half(&self, session: &mut Option<Session>) -> Result<()> {
        if session.is_some_and(|s| Whole::of(s).is_none()) {
            self.establish(session)?;
        }
        Ok(())
    }

    /// Have a whole session, or the one before it, which the server then says
    /// is gone: a try that failed half way leaves neither to go on from.
    pub(super) fn go_on(&self) -> Result<()> {
        self.holding(|session| {
            self.finish_half(session)?;
            *lock(&self.made) = session.and_then(Whole::of).map(Made::whole);
            Ok(())
        })
    }

    /// Hold calls while `unworded` says so.
    pub fn hold_while(&self, unworded: Box<dyn Fn() -> bool + Send + Sync>) {
        // Set once, before the mount serves anything.
        let _ = self.unworded.set(unworded);
    }

    /// Where a file that is reclaimed may be looked up.
    pub fn named_by(&self, names: Box<super::Names>) {
        // Set once, before the mount serves anything.
        let _ = self.names.set(names);
    }

    /// Before a file is reclaimed, look it up by a name: a server that
    /// restarted remembers no file's folder, and makes a reclaim of one it
    /// cannot place wait for every folder lent that might hold it, whose
    /// holder may be waiting here in the same way.
    fn show_reclaimed(&self, session: Half, open: &Opened) -> Result<()> {
        let Some((folder, name)) = self.names.get().and_then(|of| of(&open.handle)) else {
            return Ok(());
        };
        let looked = self.on_new_session(session, &open.cred, Class::Repeatable, || {
            let mut ops = Ops::on(&folder, OpCode::Lookup)?;
            ops.bytes.opaque(&name)?;
            Ok(ops)
        });
        match looked {
            // One that fails leaves the file not placed, which is only slower.
            Err(e) if went_away(&e) => Err(e),
            _ => Ok(()),
        }
    }

    /// This machine is a copy of the one that made the session: go on as the
    /// client `owner`. The session is the original's, so the next call makes
    /// another. Kept, so that a successor does so too. The link's thread asks,
    /// and a reclaim that has the session may wait for that very thread to give
    /// a folder back: it is stopped first.
    pub fn copied(&self, owner: Vec<u8>) -> Result<()> {
        self.stopping.store(true, Ordering::Release);
        self.channel.retire("this machine is a copy");
        let mut session = wait::lock(&self.session, On::Session);
        *lock(&self.owner) = owner;
        log(format_args!(
            "copies_total={}: this machine is a copy: it goes on under a name of its own",
            counted(&self.counts.copies)
        ));
        if let Some(held) = session.as_mut() {
            lock(&self.disowned).push(held.id);
            held.reclaim = Reclaim::Opens;
        }
        let kept = session.map_or(Ok(()), |held| self.store.set_session(held));
        *lock(&self.made) = None;
        self.stopping.store(false, Ordering::Release);
        // Calls waiting on it go again, or fail, now.
        self.channel.retire("this machine is a copy");
        Ok(kept?)
    }

    /// The server no longer has session `old`. One caller does the work.
    pub(super) fn recover(&self, old: SessionId) -> Result<()> {
        self.holding(|session| {
            if session.is_some_and(|s| s.id != old) {
                return Ok(());
            }
            log(format_args!(
                "recoveries_total={}: the server no longer has the session: establishing another",
                counted(&self.counts.recoveries)
            ));
            self.establish(session)
        })
    }

    /// EXCHANGE_ID and CREATE_SESSION. A client the server does not know, or
    /// one that stopped while reclaiming, reclaims what it holds and says when
    /// it is done. `session` changes only when a new one exists, so a failure
    /// here is tried again by the next call. A server that goes away meanwhile
    /// is no failure: it is begun again with the one that is there now.
    pub(super) fn establish(&self, session: &mut Option<Session>) -> Result<()> {
        let mut patience = Patience::new(self.patience);
        loop {
            match self.establish_once(session) {
                Err(e) if went_away(&e) && !self.stops() && !patience.out() => {
                    log(format_args!(
                        "the server went away while a session was made: {e}: once more"
                    ));
                    wait::on(On::Session).sleep(Duration::from_millis(100));
                }
                done => return done,
            }
        }
    }

    fn establish_once(&self, session: &mut Option<Session>) -> Result<()> {
        *lock(&self.made) = None;
        // Kept requests of the old session cannot be answered any more, and
        // reclaiming needs their slots.
        self.abandon_resumed();
        let (client, sequence, confirmed) = self.exchange_id()?;
        // CREATE_SESSION makes the server know the client. A try after one that
        // got no further, by this process or its successor, would take that
        // for nothing left to reclaim, and the server refuses every OPEN of a
        // client that never says it is done: so it is written down first.
        if !confirmed && let Some(old) = session.as_mut() {
            old.reclaim = Reclaim::Opens;
            self.store.set_session(*old)?;
        }
        let (id, slots) = self.create_session(client, sequence)?;
        self.slots.limit(slots);
        let reclaim = match *session {
            Some(old) if confirmed && old.reclaim != Reclaim::Complete => old.reclaim,
            // Given to this same client, not to one before it.
            Some(old) if confirmed && old.client == client => Reclaim::Complete,
            _ => Reclaim::Opens,
        };
        let mut made = Session {
            client,
            id,
            slots,
            reclaim,
            limits: session.and_then(|old| old.limits),
        };
        self.store.set_session(made)?;
        // Said before anything is reclaimed: the server may first ask back a
        // folder lent to this mount, and only its link, which names this
        // session, can say that the folder and the open are the same mount's.
        *lock(&self.made) = Some(Made::half(Half(made)));
        if made.reclaim == Reclaim::Opens {
            for open in self.store.opens() {
                self.reclaim(Half(made), open)?;
            }
            made.reclaim = Reclaim::Complete;
            self.store.set_session(made)?;
        }
        if made.reclaim == Reclaim::Complete {
            // The next call goes on from here if this one fails.
            *session = Some(made);
            self.complete_reclaim(Half(made))?;
            made.reclaim = Reclaim::Done;
            self.store.set_session(made)?;
        }
        *session = Some(made);
        *lock(&self.made) = Whole::of(made).map(Made::whole);
        Ok(())
    }

    fn complete_reclaim(&self, session: Half) -> Result<()> {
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
        args.opaque(&lock(&self.owner))?;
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

    /// The mount is gone and holds nothing: the server may forget this client
    /// now, not at the end of its lease (RFC 8881 §18.37, §18.50).
    pub fn depart(&self) -> Result<()> {
        // DESTROY_SESSION is taken only on a connection that carried a
        // SEQUENCE of that session, which this one may not have yet.
        self.root(&Cred::default())?;
        // A RELEASE the kernel had not sent when it unmounted never comes, and
        // a client with an open is not forgotten.
        for open in self.store.opens() {
            if let Err(e) = self.request(Unique(0), &|| ()).close(open.id) {
                log(format_args!(
                    "open {}: not closed at unmount: {e}",
                    open.id.0
                ));
            }
        }
        let Some(session) = wait::lock(&self.session, On::Session).take() else {
            return Ok(());
        };
        // Gone already: the answer to an earlier send was lost.
        let gone = |done: Result<()>, as_gone: Status| match done {
            Err(Error::Status { status, .. }) if status == as_gone => Ok(()),
            done => done,
        };
        let mut args = Output::default();
        args.0.extend_from_slice(&session.id.0);
        let done = bare(self, OpCode::DestroySession, &args.0, |_| Ok(()));
        gone(done, BAD_SESSION)?;
        let mut args = Output::default();
        args.quad(session.client.0);
        let done = bare(self, OpCode::DestroyClientid, &args.0, |_| Ok(()));
        gone(done, STALE_CLIENT)
    }

    /// A call that may not ask for another session, so the server losing this
    /// one fails it: what a session still being established needs.
    pub(super) fn on_new_session(
        &self,
        session: impl Into<Half>,
        cred: &Cred,
        class: Class,
        build: impl Fn() -> Result<Ops>,
    ) -> Result<Answer> {
        let session = session.into();
        let mut backoff = Backoff::new(self.patience);
        loop {
            if self.stops() {
                return Err(Error::Unreachable(None));
            }
            let ops = build()?;
            let slot = self.slots.wait(On::Slot);
            let mut pending = self.start(slot, session, ops, cred, class, None)?;
            match self.finish(&mut pending)? {
                Finished::Reply(answer) | Finished::Unasked(answer) => return Ok(answer),
                Finished::Later(_) => backoff.put_off(&mut wait::on(On::Session)),
                Finished::Again(_) if backoff.wait(&mut wait::on(On::Session)) => {}
                Finished::Again(_) => return Err(Error::Later),
                Finished::Gone { .. } => {
                    return Err(Error::Status {
                        op: OpCode::Sequence,
                        status: BAD_SESSION,
                    });
                }
            }
        }
    }

    /// Give one open and its locks to the new server instance. What it will
    /// not take back is marked lost, loudly.
    fn reclaim(&self, session: Half, mut open: Opened) -> Result<()> {
        match open.state {
            // The server never had it, or has it no more already.
            OpenState::Lost | OpenState::Reopen | OpenState::Local { .. } => return Ok(()),
            // Its OPEN was never answered, and the server that had it is gone.
            // One that a call of this process has in hand is that call's to
            // drop: it may send the OPEN again.
            OpenState::Pending => {
                if lock(&self.owners).forget(open.unique, open.id) {
                    log(format_args!("open {}: dropped unanswered", open.id.0));
                    self.store.drop_open(open.id);
                }
                return Ok(());
            }
            OpenState::Open(_) => {}
        }
        self.show_reclaimed(session, &open)?;
        match self.reclaim_open(session, &mut open) {
            Ok(()) => {
                self.store.change_open(open.id, &mut |now| {
                    now.state = open.state;
                    now.locks.retain_mut(|owner| {
                        let new = open.locks.iter().find(|l| l.owner == owner.owner);
                        owner.state = new.map_or(owner.state, |new| new.state);
                        new.is_some() || !owner.held.is_empty()
                    });
                })?;
            }
            Err(e) if went_away(&e) => return Err(e),
            Err(e @ Error::Status { op, status }) => {
                let locked = open.locks.iter().any(|owner| !owner.held.is_empty());
                // A lock that would not come back is a loss, whatever it said.
                match refused_at(status.0, op == OpCode::Open, locked) {
                    Refused::Reopen => {
                        self.store.change_open(open.id, &mut |now| {
                            now.state = OpenState::Reopen;
                            // Their stateids went with the client.
                            now.locks.clear();
                        })?;
                    }
                    Refused::Lost => {
                        self.mark_lost(open.id, format_args!("not reclaimed: {e}"));
                    }
                }
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Renew the lease if a lapse would lose something, an open or a lock
    /// under one (RFC 8881 §8.3): nothing else carries it while no program
    /// calls. Holding neither, it is left to lapse, so that an idle volume can
    /// sleep. Returns when to ask again: thrice in a lease.
    pub fn keep_lease(&self) -> Duration {
        let held = |open: &Opened| matches!(open.state, OpenState::Open(_));
        let gone = || self.gone.load(Ordering::Acquire);
        // Also while write backs fail: only an answer ends that.
        if (gone() || self.store.opens().iter().any(held))
            && let Err(e) = self.renew()
        {
            log(format_args!(
                "renewal_errors_total={}: the lease was not renewed: {e}",
                counted(&self.counts.renewal_errors)
            ));
        }
        let limits = || wait::lock(&self.session, On::Session).and_then(|s| s.limits);
        // Not read yet by a process that took up a session half made.
        if limits().is_none()
            && let Err(e) = self.read_limits()
        {
            log(format_args!("the server's limits were not read: {e}"));
        }
        if gone() {
            return UNREAD;
        }
        limits().map_or(UNREAD, |limits| (limits.lease / 3).max(UNREAD))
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
        let mut session = wait::lock(&self.session, On::Session);
        let made = session.as_mut().ok_or(Error::Unreachable(None))?;
        made.limits = Some(limits);
        self.store.set_session(*made)?;
        Ok(())
    }
}
