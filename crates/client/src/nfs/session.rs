//! Slots, their connections and the calls made on them (RFC 8881 §2.10).
//!
//! All slots send on one connection ([`Channel`]). A call is
//! [`Client::start`], which sends it, and [`Client::finish`], which takes its
//! reply: several started before one is finished are in flight at once,
//! without a thread for any.
use super::{
    Class, Client, Error, Result,
    compound::{Compound, Ops, Results, Ticket},
    conn::{Call, Lost, Reply},
    counted,
    establish::Half,
    rpc::Cred,
    store::{Kept, KeptRef, SessionId, Unique},
    waiter,
};
use crate::{
    fuse::On,
    log, pool,
    sync::lock,
    wait::{self, Named},
};
use glidenfs_kernels::{
    client_call::{self as decide, Next, Seen, Step},
    opcode::OpCode,
};
use glidenfs_wire::{
    status::{DELAY, GRACE, OK},
    xdr::{Input, Status},
};
use std::{
    io,
    sync::{Arc, Condvar, Mutex, PoisonError, atomic::Ordering},
    time::{Duration, Instant},
};

/// The first pause before something is tried again, doubled each time.
const PAUSE: Duration = Duration::from_millis(2);
/// The longest pause.
const LONGEST_PAUSE: Duration = Duration::from_millis(500);
/// The longest pause before a request the server still runs is sent again:
/// each time may carry 1 MiB, and only a call already long sees it.
const LONGEST_STILL_RUNNING: Duration = Duration::from_secs(5);
/// SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED, EXPIRED_SOME_STATE_REVOKED,
/// ADMIN_STATE_REVOKED and RECALLABLE_STATE_REVOKED (RFC 8881 §18.46.3).
const STATE_REVOKED: u32 = 0x08 | 0x10 | 0x20 | 0x40;

/// The slots nobody is using.
pub(super) struct Slots {
    free: Mutex<Free>,
    returned: Condvar,
}

struct Free {
    /// Each with the call sent on it whose reply was not taken.
    slots: Vec<(u32, Option<Call>)>,
    /// Slots the server grants: the others are not used.
    granted: u32,
}

/// A slot taken, which goes back when dropped. Nothing is read or written
/// then: a reply still on its way is taken by the slot's next request.
pub(super) struct Lease {
    home: Arc<Slots>,
    index: u32,
    /// A request went out on the slot and its reply was not taken.
    unread: Option<Call>,
}

impl Lease {
    /// Send, after taking the reply nobody took, so that this request does not
    /// overtake that one.
    fn send(
        &mut self,
        client: &Client,
        cred: &Cred,
        arguments: &[u8],
    ) -> std::result::Result<(), Lost> {
        if let Some(old) = self.unread.take()
            && let Err(lost) = old.receive()
        {
            // It concerns the old request: this one goes on a new connection.
            client.failed(&lost);
        }
        self.unread = Some(client.channel.send(cred, arguments)?);
        Ok(())
    }

    fn receive(&mut self) -> std::result::Result<Reply, Lost> {
        match self.unread.take() {
            Some(call) => call.receive(),
            None => Err(Lost {
                error: io::ErrorKind::NotConnected.into(),
                first: false,
            }),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let unread = self.unread.take();
        let mut free = lock(&self.home.free);
        if self.index < free.granted {
            free.slots.push((self.index, unread));
            self.home.returned.notify_one();
        }
    }
}

impl Slots {
    pub(super) fn new(count: u32) -> Self {
        let slots = (0..count).rev().map(|index| (index, None));
        Self {
            free: Mutex::new(Free {
                slots: slots.collect(),
                granted: count,
            }),
            returned: Condvar::new(),
        }
    }

    pub(super) fn count(&self) -> u32 {
        lock(&self.free).granted
    }

    /// Use no slot numbered `granted` or above.
    pub(super) fn limit(&self, granted: u32) {
        let mut free = lock(&self.free);
        free.granted = free.granted.min(granted);
        free.slots.retain(|(index, _)| *index < granted);
    }

    fn lease(self: &Arc<Self>, (index, unread): (u32, Option<Call>)) -> Lease {
        Lease {
            home: Arc::clone(self),
            index,
            unread,
        }
    }

    /// Take the free slot numbered `index`, for the request kept on it.
    pub(super) fn reserve(self: &Arc<Self>, index: u32) -> Option<Lease> {
        let slot = {
            let mut free = lock(&self.free);
            let at = free.slots.iter().position(|(free, _)| *free == index)?;
            free.slots.swap_remove(at)
        };
        Some(self.lease(slot))
    }

    /// Wait for a slot, under the name `named`. Only for a caller that holds
    /// none.
    pub(super) fn wait(self: &Arc<Self>, named: On) -> Lease {
        let mut free = lock(&self.free);
        let mut waits = None;
        loop {
            if let Some(slot) = free.slots.pop() {
                drop(free);
                return self.lease(slot);
            }
            waits.get_or_insert_with(|| wait::on(named));
            free = self
                .returned
                .wait(free)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// A slot if at least half stay free, for what may be done later instead.
    pub(super) fn spare(self: &Arc<Self>) -> Option<Lease> {
        let slot = {
            let mut free = lock(&self.free);
            let left = u32::try_from(free.slots.len()).unwrap_or(u32::MAX);
            (left > free.granted.div_ceil(2)).then(|| free.slots.pop())??
        };
        Some(self.lease(slot))
    }
}

/// A request and the slot it goes on.
pub(super) struct Pending {
    slot: Lease,
    pub(super) sent: Sent,
    /// A write of the kernel's pages ([`Client::write_back`]).
    pub(super) back: bool,
}

pub(super) struct Sent {
    pub(super) request: Compound,
    cred: Cred,
    class: Class,
    /// The program's request, if these bytes are kept for a successor.
    pub(super) keep: Option<Unique>,
    ticket: Ticket,
    step: Step,
    /// Why the last transmission never left.
    failure: Option<Lost>,
    /// A transmission got no answer.
    unanswered: bool,
    /// When it was last put on the wire, for an operator.
    at: Instant,
}

impl Pending {
    /// The session the request is made under.
    pub(super) fn session(&self) -> SessionId {
        self.sent.ticket.session
    }

    /// The slot and the sequence number the request took.
    pub(super) fn used(&self) -> (u32, u32) {
        (self.sent.ticket.slot, self.sent.ticket.sequence)
    }
}

/// Leave to send a request again as a new one: none of it ran, or running it
/// twice is harmless. Only the outcomes that say so carry it.
pub(super) struct Unrun(());

/// A change that ran: it is not made again.
pub(super) enum Ran {
    /// Every operation has its result.
    Told(Answer),
    /// The GETATTR after it was put off: it is asked by another request.
    Unasked(Answer),
}

/// What became of the GETATTR after a change that ran.
#[derive(Clone, Copy)]
pub(super) enum Getattr {
    /// Its result is among the others.
    Answered,
    /// Ask again.
    PutOff,
}

impl Ran {
    /// The results, for a caller that wants no attributes after the change.
    pub(super) fn without_attributes(self) -> Answer {
        match self {
            Self::Told(answer) | Self::Unasked(answer) => answer,
        }
    }

    /// The results, and whether the attributes are among them.
    pub(super) fn with_attributes(self) -> (Answer, Getattr) {
        match self {
            Self::Told(answer) => (answer, Getattr::Answered),
            Self::Unasked(answer) => (answer, Getattr::PutOff),
        }
    }
}

/// How a finished call came out.
pub(super) enum Finished {
    /// The operations' results.
    Reply(Answer),
    /// Those of a change that ran, its trailing GETATTR put off.
    Unasked(Answer),
    /// Build the request again and start it.
    Again(Unrun),
    /// The server says not now. None of it ran.
    Later(Unrun),
    /// The server no longer has the session: recover from it first.
    Gone {
        /// The session.
        old: SessionId,
        /// If the request may then be made again.
        again: Option<Unrun>,
    },
}

/// A COMPOUND's reply.
pub(super) struct Answer {
    reply: Reply,
    /// Where the results after SEQUENCE start.
    at: usize,
}

impl Answer {
    pub(super) fn results(&self) -> Results<'_> {
        Results {
            x: Input(self.reply.body().get(self.at..).unwrap_or_default()),
        }
    }

    /// Of a COMPOUND that was put off: whether what was put off is the
    /// GETATTR after an operation that changed something.
    fn changed(&self) -> bool {
        let results = self.reply.body().get(self.at..).unwrap_or_default();
        let is = |at: Option<&[u8]>, code: OpCode| at == Some(&code.wire().to_be_bytes()[..]);
        // Each result is its operation and its status, then its value: PUTFH
        // has none, and neither has the one that failed.
        let second = results.get(8..12);
        let last = results.len().checked_sub(8);
        is(last.and_then(|at| results.get(at..at + 4)), OpCode::Getattr)
            && !is(second, OpCode::Getattr)
            && !is(second, OpCode::Getfh)
    }
}

/// The time given to trying again. It runs from the first failure, not from
/// the first send: a call that waited its whole patience for a connection
/// that then failed is still sent again.
pub(super) struct Patience {
    for_: Duration,
    deadline: Option<Instant>,
}

impl Patience {
    pub(super) fn new(for_: Duration) -> Self {
        Self {
            for_,
            deadline: None,
        }
    }

    /// Whether there is no more time; the first asking starts the clock.
    pub(super) fn out(&mut self) -> bool {
        let now = Instant::now();
        now >= *self.deadline.get_or_insert(now + self.for_)
    }

    /// The last tries got somewhere.
    pub(super) fn renew(&mut self) {
        self.deadline = None;
    }
}

/// The pauses between tries, until patience is out.
pub(super) struct Backoff {
    pause: Duration,
    patience: Patience,
}

impl Backoff {
    pub(super) fn new(patience: Duration) -> Self {
        Self {
            pause: PAUSE,
            patience: Patience::new(patience),
        }
    }

    /// Pause, and say yes; or say that there is no more time.
    pub(super) fn wait(&mut self, waits: &mut Named) -> bool {
        if self.patience.out() {
            return false;
        }
        self.put_off(waits);
        true
    }

    /// Pause, however long it has been: a server that says to ask again is
    /// waited for, as by a hard mount.
    pub(super) fn put_off(&mut self, waits: &mut Named) {
        waits.sleep(self.pause);
        self.pause = (self.pause * 2).min(LONGEST_PAUSE);
    }
}

/// The wait of [`Client::finish`] for a request the server is not done with.
#[derive(Default)]
struct StillRunning {
    pause: Duration,
    since: Option<Instant>,
    told: bool,
}

impl StillRunning {
    /// Pause before the request is sent again. The thread waits in place, so
    /// it gives up the place it has among calls taken up again.
    fn wait(&mut self, client: &Client, sent: &Sent, waits: &mut Named) {
        pool::waits_in_place();
        let since = *self.since.get_or_insert_with(Instant::now);
        if !self.told && since.elapsed() >= waiter::LONG {
            self.told = true;
            log(format_args!(
                "put_off_long_total={}: the server has only said to wait for {}s: \
                 it is not done with the request on slot {}",
                counted(&client.counts.put_off_long),
                since.elapsed().as_secs(),
                sent.ticket.slot,
            ));
        }
        self.pause = (self.pause * 2).clamp(PAUSE, LONGEST_STILL_RUNNING);
        waits.sleep(self.pause);
    }
}

/// `waits`, under the name `on` from now.
fn waiting(waits: &mut Option<Named>, on: On) -> &mut Named {
    let named = waits.get_or_insert_with(|| wait::on(on));
    named.becomes(on);
    named
}

/// The server's word on a request it did not get past SEQUENCE.
fn refused_by_sequence(status: Status) -> Error {
    Error::Status {
        op: OpCode::Sequence,
        status,
    }
}

/// What a reply says of the COMPOUND and of its SEQUENCE.
struct Judged {
    seen: Seen,
    /// Where the results after SEQUENCE start.
    at: usize,
    /// sr_status_flags.
    flags: u32,
}

fn judge(body: &[u8]) -> Result<Judged> {
    let refused = |status: Status| Judged {
        seen: Seen::Refused(status.0),
        at: body.len(),
        flags: 0,
    };
    let mut x = Input(body);
    let status = Status(x.word()?);
    x.opaque(usize::MAX)?;
    if x.word()? == 0 {
        return Ok(refused(status));
    }
    if x.word()? != OpCode::Sequence.wire() {
        return Err(Error::Protocol("a reply without SEQUENCE"));
    }
    let sequence = Status(x.word()?);
    if sequence != OK {
        return Ok(refused(sequence));
    }
    // sessionid, sequenceid, slotid, highest, target
    x.take(16 + 4 * 4)?;
    let flags = x.word()?;
    Ok(Judged {
        seen: Seen::Ran(status.0),
        at: body.len() - x.0.len(),
        flags,
    })
}

impl Client {
    /// Send `ops` under `session` on `slot`, keeping the request for a
    /// successor if it is made for `keep`.
    pub(super) fn start(
        &self,
        slot: Lease,
        session: impl Into<Half>,
        ops: Ops,
        cred: &Cred,
        class: Class,
        keep: Option<Unique>,
    ) -> Result<Pending> {
        let session = session.into();
        let ticket = Ticket {
            session: session.id,
            slot: slot.index,
            sequence: self.store.sequence(slot.index).wrapping_add(1),
        };
        let highest = session.slots.saturating_sub(1);
        let sent = Sent {
            request: Compound::new(ticket, highest, class, ops),
            cred: cred.clone(),
            class,
            keep,
            ticket,
            step: Step::AsSent,
            failure: None,
            unanswered: false,
            at: Instant::now(),
        };
        self.record(&sent)?;
        let mut pending = Pending {
            slot,
            sent,
            back: false,
        };
        self.transmit(&mut pending);
        Ok(pending)
    }

    /// A kept request, to be sent again byte for byte on its own slot: the
    /// server answers from its reply cache if it ran it.
    pub(super) fn kept_request(&self, slot: Lease, kept: Kept) -> Result<Pending> {
        let (request, ticket) = Compound::kept(kept.request)?;
        let sent = Sent {
            request,
            ticket,
            cred: kept.cred,
            class: Class::Once,
            keep: Some(kept.unique),
            step: Step::AsSent,
            failure: None,
            // The server that had it may have run it.
            unanswered: true,
            at: Instant::now(),
        };
        Ok(Pending {
            slot,
            sent,
            back: false,
        })
    }

    /// Send `pending`'s bytes; a failure is told by [`Client::finish`].
    pub(super) fn transmit(&self, pending: &mut Pending) {
        let Pending { slot, sent, .. } = pending;
        sent.at = Instant::now();
        // Sent again, a request of the original's session would be answered
        // from its reply cache.
        let done = if !self.worded_or_stopped() {
            Err(Lost {
                error: io::ErrorKind::TimedOut.into(),
                first: false,
            })
        } else if self.disowned(sent.ticket.session) {
            Err(Lost {
                error: io::ErrorKind::NotConnected.into(),
                first: false,
            })
        } else {
            slot.send(self, &sent.cred, sent.request.bytes())
        };
        if let Err(lost) = done {
            self.failed(&lost);
            sent.failure = Some(lost);
        }
    }

    /// [`decide::unconsumed`], written down.
    fn not_consumed(&self, sent: &Sent, status: u32) -> Result<()> {
        if let Some(before) = decide::unconsumed(sent.ticket.sequence, status) {
            self.store.set_slot(sent.ticket.slot, before, None)?;
        }
        Ok(())
    }

    /// Write down what is about to be sent.
    fn record(&self, sent: &Sent) -> Result<()> {
        let kept = sent.keep.map(|unique| KeptRef {
            unique,
            cred: &sent.cred,
            request: sent.request.bytes(),
        });
        self.store
            .set_slot(sent.ticket.slot, sent.ticket.sequence, kept)?;
        Ok(())
    }

    /// Take the reply, reconnecting and sending the request again as long as
    /// `patience` allows. An operation the server puts off is not waited for.
    ///
    /// A request the server may still be running is: a DELAY on SEQUENCE is no
    /// reply yet, and the same bytes go again on the same slot until there is
    /// one. Given back then, the slot would go to the next call, which could
    /// not be made on it, and the request, made anew on another, could be
    /// overtaken by a later one and then undo it. No outcome here says "still
    /// running", so no caller can let such a request go. Only a server that
    /// says nothing for `patience` is given up on.
    ///
    /// The slot stays taken until `pending` is dropped.
    pub(super) fn finish(&self, pending: &mut Pending) -> Result<Finished> {
        let mut backoff = Backoff::new(self.patience);
        let mut broke = None;
        let mut still_running = StillRunning::default();
        // What this request waits on once it is no longer just a reply.
        let mut waits = None;
        loop {
            let received = match pending.sent.failure.take() {
                Some(lost) => Err(lost),
                None => pending.slot.receive().inspect_err(|e| self.failed(e)),
            };
            if self.disowned(pending.sent.ticket.session) {
                return Ok(self.left_behind(&pending.sent));
            }
            let sent = &mut pending.sent;
            let (seen, reply) = match received {
                Ok(reply) => {
                    self.stats.rpc.observe(sent.at.elapsed());
                    self.gone.store(false, Ordering::Release);
                    let Judged { seen, at, flags } = judge(reply.body())?;
                    if flags & STATE_REVOKED != 0 {
                        self.revoked.store(true, Ordering::Release);
                    }
                    (seen, Some(Answer { reply, at }))
                }
                Err(lost) => {
                    broke = Some(lost.error);
                    sent.unanswered = true;
                    (Seen::Nothing, None)
                }
            };
            let seen = match (seen, &reply) {
                // Only a request of a program's asks for them after a change.
                (Seen::Ran(s), Some(answer))
                    if (s == DELAY.0 || s == GRACE.0)
                        && sent.keep.is_some()
                        && answer.changed() =>
                {
                    Seen::Changed
                }
                (seen, _) => seen,
            };
            match decide::next(seen, sent.class, sent.step) {
                Next::Finish => {
                    return match (seen, reply) {
                        (Seen::Refused(status), _) => {
                            self.not_consumed(sent, status)?;
                            Err(refused_by_sequence(Status(status)))
                        }
                        (Seen::Changed, Some(answer)) => Ok(Finished::Unasked(answer)),
                        (_, Some(answer)) => Ok(Finished::Reply(answer)),
                        (_, None) => Err(Error::Protocol("no reply to finish with")),
                    };
                }
                Next::Unknown => return Err(Error::Indeterminate),
                Next::Recover => {
                    return Ok(Finished::Gone {
                        old: sent.ticket.session,
                        again: decide::may_repeat(sent.class, sent.unanswered).then_some(Unrun(())),
                    });
                }
                Next::Again => return Ok(Finished::Again(Unrun(()))),
                // Still running, or too busy to take it: which, is not said.
                Next::ResendLater => {
                    // An answer to ask again is an answer: the time for none
                    // starts anew.
                    backoff.patience.renew();
                    let waits = waiting(&mut waits, On::ServerStillRunning);
                    still_running.wait(self, sent, waits);
                }
                Next::AgainLater => return Ok(Finished::Later(Unrun(()))),
                Next::StepBack => self.resequence(sent, sent.step.back())?,
                Next::StepForward => self.resequence(sent, Step::Forward)?,
                // Also when it was the server that refused the connection.
                Next::Reconnect => {
                    if let Some(answer) = &reply {
                        answer.reply.retire_connection("the server refused it");
                    }
                    // A write back waits no longer for a server that
                    // another has already given up on.
                    let gone = pending.back && self.gone.load(Ordering::Acquire);
                    let waits = waiting(&mut waits, On::ServerSilent);
                    if gone || !backoff.wait(waits) {
                        if pending.back {
                            self.gone.store(true, Ordering::Release);
                        }
                        return Err(match seen {
                            Seen::Refused(status) => refused_by_sequence(Status(status)),
                            Seen::Nothing | Seen::Ran(_) | Seen::Changed => {
                                Error::Unreachable(broke)
                            }
                        });
                    }
                }
            }
            self.transmit(pending);
        }
    }

    /// A call out when the machine was copied. It never goes on that session
    /// again: one that may be made twice is made anew on the copy's, and any
    /// other fails, as after a lost session.
    fn left_behind(&self, sent: &Sent) -> Finished {
        let repeatable = sent.class.repeatable();
        if !repeatable {
            log(format_args!(
                "abandoned_total={}: a call out when this machine was copied failed: \
                 it may not be made twice",
                counted(&self.counts.abandoned)
            ));
        }
        Finished::Gone {
            old: sent.ticket.session,
            again: repeatable.then_some(Unrun(())),
        }
    }

    /// Run `call` until the server no longer puts it off, for the client's own
    /// calls.
    pub(super) fn patiently<T>(&self, call: impl Fn() -> Result<T>) -> Result<T> {
        let mut backoff = Backoff::new(self.patience);
        loop {
            match call() {
                Err(Error::Later) => backoff.put_off(&mut wait::on(On::ServerLater)),
                done => return done,
            }
        }
    }

    /// Move `sent` to the sequence before or after its own, and write it down.
    fn resequence(&self, sent: &mut Sent, step: Step) -> Result<()> {
        sent.ticket.sequence = step.sequence(sent.ticket.sequence);
        sent.step = step;
        sent.request.set_sequence(sent.ticket.sequence)?;
        self.record(sent)?;
        Ok(())
    }

    /// Make one call that may be repeated, building it again for each new
    /// start. [`Error::Later`]: ask again after a pause.
    pub(super) fn call(&self, cred: &Cred, build: impl Fn() -> Result<Ops>) -> Result<Answer> {
        let mut patience = Patience::new(self.patience);
        loop {
            let session = self.session()?;
            let ops = build()?;
            let slot = self.slots.wait(On::Slot);
            let mut pending = self.start(slot, session, ops, cred, Class::Repeatable, None)?;
            let finished = self.finish(&mut pending)?;
            drop(pending);
            match finished {
                Finished::Reply(answer) | Finished::Unasked(answer) => {
                    self.check_revoked();
                    return Ok(answer);
                }
                Finished::Gone { old, .. } => self.recover(old)?,
                Finished::Again(_) => {}
                Finished::Later(_) => return Err(Error::Later),
            }
            if patience.out() {
                return Err(Error::Unreachable(None));
            }
        }
    }
}
