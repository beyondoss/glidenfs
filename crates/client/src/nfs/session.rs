//! Slots, their connections and the calls made on them (RFC 8881 §2.10).
//!
//! A slot owns a TCP connection, so a reply needs no matching and a failed
//! connection concerns one request. A call is [`Client::start`], which sends
//! it, and [`Client::finish`], which takes its reply: several started before
//! one is finished are in flight at once, without a thread for any.
use super::{
    Client, Error, Result,
    compound::{Ops, Results},
    decide::{self, Class, Next, Seen, Step},
    rpc::{Conn, Cred, Reply},
    store::{Kept, KeptRef, Session, SessionId, Unique},
};
use crate::sync::lock;
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{
    status::OK,
    xdr::{Input, Output, Status},
};
use std::{
    sync::{
        Condvar, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

/// The first pause before a request is sent again, doubled each time.
const PAUSE: Duration = Duration::from_millis(2);
/// The longest pause.
const LONGEST_PAUSE: Duration = Duration::from_millis(500);
/// SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED, EXPIRED_SOME_STATE_REVOKED,
/// ADMIN_STATE_REVOKED and RECALLABLE_STATE_REVOKED (RFC 8881 §18.46.3).
const STATE_REVOKED: u32 = 0x08 | 0x10 | 0x20 | 0x40;
/// Where sa_sequenceid starts in [`arguments`]: after the tag, the minor
/// version, the count, the opcode and the session ID.
const SEQUENCE_AT: usize = 4 * 4 + 16;
/// Where the operations after SEQUENCE start: sa_sequenceid, sa_slotid,
/// sa_highest_slotid and sa_cachethis follow [`SEQUENCE_AT`].
pub(super) const OPS_AT: usize = SEQUENCE_AT + 4 * 4;

pub(super) struct Slot {
    index: u32,
    conn: Option<Conn>,
}

/// The slots nobody is using.
pub(super) struct Slots {
    free: Mutex<Vec<Slot>>,
    returned: Condvar,
    /// Slots the server grants: the others are not used.
    all: AtomicU32,
}

/// Whether taking a slot may wait.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Take {
    /// Wait for one. Only by a caller that holds none.
    Wait,
    /// Only if at least half stay free, for what may be done later instead.
    Spare,
}

impl Slots {
    pub(super) fn new(count: u32) -> Self {
        let free = (0..count).rev().map(|index| Slot { index, conn: None });
        Self {
            free: Mutex::new(free.collect()),
            returned: Condvar::new(),
            all: AtomicU32::new(count),
        }
    }

    pub(super) fn count(&self) -> u32 {
        self.all.load(Ordering::Acquire)
    }

    /// Use no slot numbered `granted` or above.
    pub(super) fn limit(&self, granted: u32) {
        let mut free = lock(&self.free);
        self.all.fetch_min(granted, Ordering::AcqRel);
        free.retain(|slot| slot.index < granted);
    }

    /// Take the free slot numbered `index`, for the request kept on it.
    pub(super) fn reserve(&self, index: u32) -> Option<Slot> {
        let mut free = lock(&self.free);
        let at = free.iter().position(|slot| slot.index == index);
        at.map(|at| free.swap_remove(at))
    }

    fn take(&self, how: Take) -> Option<Slot> {
        let mut free = lock(&self.free);
        if how == Take::Spare {
            let left = u32::try_from(free.len()).unwrap_or(u32::MAX);
            return (left > self.count().div_ceil(2))
                .then(|| free.pop())
                .flatten();
        }
        loop {
            if let Some(slot) = free.pop() {
                return Some(slot);
            }
            free = self
                .returned
                .wait(free)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(super) fn put(&self, slot: Slot) {
        let mut free = lock(&self.free);
        if slot.index < self.count() {
            free.push(slot);
            self.returned.notify_one();
        }
    }
}

/// A request sent and not yet answered.
pub(super) struct Pending<'a> {
    client: &'a Client,
    /// Taken by `finish`.
    slot: Option<Slot>,
    sent: Sent,
}

/// Where one transmission stands.
#[derive(Clone, Copy)]
struct Ticket {
    session: SessionId,
    slot: u32,
    sequence: u32,
}

struct Sent {
    arguments: Vec<u8>,
    cred: Cred,
    class: Class,
    /// The program's request, if these bytes are kept for a successor.
    keep: Option<Unique>,
    ticket: Ticket,
    step: Step,
    /// The bytes are on a connection that has not failed.
    on_wire: bool,
    /// Why the last transmission never left.
    failure: Option<std::io::Error>,
    /// A transmission got no answer.
    unanswered: bool,
}

impl Drop for Pending<'_> {
    /// A reply nobody wants is read all the same, so that the slot's next
    /// request does not overtake this one.
    fn drop(&mut self) {
        if let Some(mut slot) = self.slot.take() {
            // Still unanswered, and the reply cannot be drained.
            if self.sent.on_wire && slot.conn.as_mut().is_none_or(|c| c.receive().is_err()) {
                slot.conn = None;
            }
            self.client.slots.put(slot);
        }
    }
}

/// How a finished call came out.
pub(super) enum Finished {
    /// The operations' results.
    Reply(Answer),
    /// Build the request again and start it: it did not happen, or running it
    /// twice is harmless.
    Again,
    /// The server no longer has the session: recover from it first.
    Gone {
        /// The session.
        old: SessionId,
        /// The request may then be made again.
        repeatable: bool,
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
    let refused = |status| Judged {
        seen: Seen::Refused(status),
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
        seen: Seen::Ran(status),
        at: body.len() - x.0.len(),
        flags,
    })
}

/// COMPOUND4args: SEQUENCE under `ticket`, then `ops`. Nothing here can fail,
/// so a slot's sequence moves only together with the bytes that carry it.
fn arguments(ticket: Ticket, highest: u32, class: Class, ops: &Ops) -> Vec<u8> {
    let mut out = Output::default();
    out.0.reserve(ops.bytes.0.len() + OPS_AT);
    // An empty tag, minor version 1.
    out.words(&[0, 1, ops.count + 1, OpCode::Sequence.wire()]);
    out.0.extend_from_slice(&ticket.session.0);
    let cache = u32::from(class == Class::Once);
    out.words(&[ticket.sequence, ticket.slot, highest, cache]);
    out.0.extend_from_slice(&ops.bytes.0);
    out.0
}

/// The session, slot and sequence a kept request was sent under.
fn ticket(request: &[u8]) -> Result<Ticket> {
    let mut x = Input(request);
    // The tag, the minor version, the count and the opcode.
    x.take(4 * 4)?;
    Ok(Ticket {
        session: SessionId(x.fixed()?),
        sequence: x.word()?,
        slot: x.word()?,
    })
}

fn transmit(client: &Client, slot: &mut Slot, sent: &mut Sent) {
    if slot.conn.as_ref().is_some_and(Conn::closed) {
        slot.conn = None;
    }
    let conn = match &mut slot.conn {
        Some(conn) => Ok(conn),
        empty => Conn::open(&client.route).map(|conn| empty.insert(conn)),
    };
    let done = conn.and_then(|conn| conn.send(&sent.cred, &sent.arguments));
    sent.on_wire = done.is_ok();
    if let Err(e) = done {
        client.failed(&e);
        slot.conn = None;
        sent.failure = Some(e);
    }
}

impl Client {
    /// Send `ops` under `session` on a free slot, keeping the request for a
    /// successor if it is made for `keep`. `None` only for [`Take::Spare`].
    pub(super) fn start(
        &self,
        session: Session,
        ops: &Ops,
        cred: &Cred,
        class: Class,
        keep: Option<Unique>,
        take: Take,
    ) -> Result<Option<Pending<'_>>> {
        let Some(slot) = self.slots.take(take) else {
            return Ok(None);
        };
        let ticket = Ticket {
            session: session.id,
            slot: slot.index,
            sequence: self.store.sequence(slot.index).wrapping_add(1),
        };
        let highest = session.slots.saturating_sub(1);
        let sent = Sent {
            arguments: arguments(ticket, highest, class, ops),
            cred: cred.clone(),
            class,
            keep,
            ticket,
            step: Step::AsSent,
            on_wire: false,
            failure: None,
            unanswered: false,
        };
        self.record(&sent);
        Ok(Some(self.send(slot, sent)))
    }

    /// Send a kept request again, byte for byte, on its own slot: the server
    /// answers from its reply cache if it ran it.
    pub(super) fn resume(&self, slot: Slot, kept: Kept) -> Result<Pending<'_>> {
        let sent = Sent {
            ticket: ticket(&kept.request)?,
            arguments: kept.request,
            cred: kept.cred,
            class: Class::Once,
            keep: Some(kept.unique),
            step: Step::AsSent,
            on_wire: false,
            failure: None,
            // The server that had it may have run it.
            unanswered: true,
        };
        Ok(self.send(slot, sent))
    }

    fn send(&self, mut slot: Slot, mut sent: Sent) -> Pending<'_> {
        transmit(self, &mut slot, &mut sent);
        Pending {
            client: self,
            slot: Some(slot),
            sent,
        }
    }

    /// Write down what is about to be sent.
    fn record(&self, sent: &Sent) {
        let kept = sent.keep.map(|unique| KeptRef {
            unique,
            cred: &sent.cred,
            request: &sent.arguments,
        });
        self.store
            .set_slot(sent.ticket.slot, sent.ticket.sequence, kept);
    }

    /// Take the reply, reconnecting and sending the request again as long as
    /// `patience` allows.
    ///
    /// The slot stays taken until `pending` is dropped.
    pub(super) fn finish(&self, pending: &mut Pending<'_>) -> Result<Finished> {
        let deadline = Instant::now() + self.patience;
        let mut pause = PAUSE;
        let mut broke = None;
        loop {
            let (Some(slot), sent) = (&mut pending.slot, &mut pending.sent) else {
                return Err(Error::Protocol("a call finished twice"));
            };
            let received = match &mut slot.conn {
                Some(conn) if sent.on_wire => conn.receive(),
                _ => Err(sent
                    .failure
                    .take()
                    .unwrap_or_else(|| std::io::ErrorKind::NotConnected.into())),
            };
            sent.on_wire = false;
            let (seen, reply) = match received {
                Ok(reply) => {
                    let Judged { seen, at, flags } = judge(reply.body())?;
                    if flags & STATE_REVOKED != 0 {
                        self.revoked.store(true, Ordering::Release);
                    }
                    (seen, Some(Answer { reply, at }))
                }
                Err(e) => {
                    self.failed(&e);
                    slot.conn = None;
                    broke = Some(e);
                    sent.unanswered = true;
                    (Seen::Nothing, None)
                }
            };
            let step = decide::next(seen, sent.class, sent.step);
            match step {
                Next::Finish => match (seen, reply) {
                    (Seen::Refused(status), _) => return Err(refused_by_sequence(status)),
                    (_, Some(answer)) => return Ok(Finished::Reply(answer)),
                    (_, None) => return Err(Error::Protocol("no reply to finish with")),
                },
                Next::Unknown => return Err(Error::Indeterminate),
                Next::Recover => {
                    return Ok(Finished::Gone {
                        old: sent.ticket.session,
                        repeatable: decide::may_repeat(sent.class, sent.unanswered),
                    });
                }
                Next::StepBack => self.resequence(sent, Step::Back)?,
                Next::StepForward => self.resequence(sent, Step::Forward)?,
                // Also when it was the server that refused the connection.
                Next::Reconnect => slot.conn = None,
                Next::ResendLater | Next::AgainLater => {}
            }
            if Instant::now() >= deadline {
                return Err(match seen {
                    Seen::Nothing => Error::Unreachable(broke),
                    Seen::Refused(status) | Seen::Ran(status) => refused_by_sequence(status),
                });
            }
            if !matches!(step, Next::StepBack | Next::StepForward) {
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
            if step == Next::AgainLater {
                return Ok(Finished::Again);
            }
            let (Some(slot), sent) = (&mut pending.slot, &mut pending.sent) else {
                return Err(Error::Protocol("a call finished twice"));
            };
            transmit(self, slot, sent);
        }
    }

    /// Move `sent` to the sequence before or after its own, and write it down.
    fn resequence(&self, sent: &mut Sent, step: Step) -> Result<()> {
        sent.ticket.sequence = match step {
            Step::Back => sent.ticket.sequence.wrapping_sub(1),
            Step::AsSent | Step::Forward => sent.ticket.sequence.wrapping_add(1),
        };
        sent.step = step;
        let bytes = sent
            .arguments
            .get_mut(SEQUENCE_AT..SEQUENCE_AT + 4)
            .ok_or(Error::Protocol("a request too short"))?;
        bytes.copy_from_slice(&sent.ticket.sequence.to_be_bytes());
        self.record(sent);
        Ok(())
    }

    /// Make one call that may be repeated, building it again for each new
    /// start.
    pub(super) fn call(&self, cred: &Cred, build: impl Fn() -> Result<Ops>) -> Result<Answer> {
        let deadline = Instant::now() + self.patience;
        loop {
            let session = self.session()?;
            let ops = build()?;
            let started = self.start(session, &ops, cred, Class::Repeatable, None, Take::Wait)?;
            let mut pending = started.ok_or(Error::Protocol("no slot"))?;
            let finished = self.finish(&mut pending)?;
            drop(pending);
            match finished {
                Finished::Reply(answer) => {
                    self.check_revoked();
                    return Ok(answer);
                }
                Finished::Gone { old, .. } => self.recover(old)?,
                Finished::Again => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::Unreachable(None));
            }
        }
    }
}
