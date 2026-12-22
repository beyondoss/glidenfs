//! SEQUENCE: admit a request to its slot, or answer it from the reply cache
//! (RFC 8881 §§2.10.6, 18.46).

use super::{Busy, Request, Stage};
use crate::bounded::Weigh;
use crate::op::MAX_OPS;
use crate::plan::{Done, Outcome, Owner, Work};
use crate::reply::{Flags, Status};
use crate::state::{Ctx, SESSION_BYTES, SLOT_BYTES, State};
use crate::types::{Caller, Channel, ClientId, Conn, Handle, Key, RequestId, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    courtesy,
    session_replay::{
        Identity, Phase, Retry, Verdict, admit_request, decide, finished, replayable, started,
    },
};

/// A request as it arrives, before its operations.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Arrival {
    /// The connection it arrived on.
    pub conn: Conn,
    /// Who sent it.
    pub caller: Caller,
    /// `session_replay::identity` of the request bytes, its digest computed
    /// by the caller.
    pub identity: Identity,
    /// Its size, for `ca_maxrequestsize`.
    pub bytes: usize,
    /// The operations in the COMPOUND, SEQUENCE included.
    pub ops: u32,
    /// SEQUENCE's arguments; `None` for a session operation on its own.
    pub sequence: Option<Sequence>,
}

/// SEQUENCE's arguments.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Sequence {
    /// sa_sessionid.
    pub session: SessionId,
    /// sa_slotid.
    pub slot: u32,
    /// sa_sequenceid.
    pub serial: u32,
    /// sa_cachethis.
    pub cache: bool,
    /// The highest slot the server still grants this session. A new request
    /// above it retires the slot (§2.10.6.1, CB_RECALL_SLOT).
    pub highest_granted: u32,
    /// The server's refusal of a request it would have to run, such as a
    /// reply that cannot fit. Nothing changes, so the sequence ID is not
    /// spent (§§2.10.6.1.2, 2.10.6.4).
    pub refuse_run: Option<Status>,
}

/// What `State::session` shows of a session.
#[derive(Clone, Copy, Debug)]
pub struct SessionView<'a, T: Types> {
    /// The session's client.
    pub client: ClientId,
    /// The fore channel's limits.
    pub fore: Channel,
    /// The back channel's.
    pub back: Channel,
    /// The callback program and credential.
    pub callback: &'a T::Callback,
}

/// What an admitted request runs under.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Admitted {
    /// The session's client.
    pub client: ClientId,
    /// The fore channel's limits.
    pub fore: Channel,
}

/// What `State::admit` says.
#[derive(Debug, Eq, Hash, PartialEq)]
pub enum Admission<T: Types> {
    /// Run its operations, then `complete` it. `Admitted` is absent for a
    /// request without SEQUENCE.
    Run(Handle, Option<Admitted>),
    /// A retry: send the cached reply.
    Replay {
        /// The reply as `complete` recorded it.
        reply: T::Reply,
        /// `sr_status_flags` as they are now (§2.10.6.1.1).
        flags: Flags,
    },
    /// A retry of a request whose reply was not cached: SEQUENCE succeeds and
    /// the next operation is NFS4ERR_RETRY_UNCACHED_REP.
    Uncached(Flags),
    /// SEQUENCE's status, or for a request without one, its operation's.
    /// Nothing changed.
    Refused(Status),
}

/// Most connections one session remembers. The oldest is forgotten first, and
/// only DESTROY_SESSION cares (SP4_NONE binds on any SEQUENCE).
const MAX_CONNS: usize = 16;

/// What a slot keeps: enough to run a request once and replay its reply.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Slot<R> {
    pub phase: Phase,
    pub record: Option<Record<R>>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Record<R> {
    pub identity: Identity,
    pub caller: Caller,
    /// Kept when the whole reply is cached.
    pub reply: Option<R>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Session<T: Types> {
    pub client: ClientId,
    /// False while the client's confirmation is being written.
    pub live: bool,
    pub slots: Vec<Slot<T::Reply>>,
    pub fore: Channel,
    pub back_channel: Channel,
    pub callback: T::Callback,
    conns: Vec<Conn>,
    /// The connection callbacks go out on.
    pub back: Option<Conn>,
    /// A CB_NULL is on its way.
    probing: bool,
    /// SEQ4_STATUS_CB_PATH_DOWN_SESSION.
    pub callback_down: bool,
}

impl<T: Types> Session<T> {
    pub(crate) fn new(
        client: ClientId,
        (fore, back_channel): (Channel, Channel),
        callback: T::Callback,
        conn: Conn,
        backchannel: bool,
    ) -> Self {
        let slot = Slot {
            phase: Phase::New,
            record: None,
        };
        Self {
            client,
            live: false,
            slots: core::iter::repeat_n(slot, fore.slots as usize).collect(),
            fore,
            back_channel,
            callback,
            conns: Vec::from([conn]),
            back: backchannel.then_some(conn),
            probing: false,
            callback_down: false,
        }
    }

    /// The request on `slot` finished: its ID is spent and, when the whole
    /// reply is cached, a retry gets it. Returns a reply it does not keep.
    pub(crate) fn record(
        &mut self,
        slot: u32,
        serial: u32,
        cache: bool,
        ops: u32,
        reply: Option<T::Reply>,
    ) -> Option<T::Reply> {
        let Some(held) = self.slots.get_mut(slot as usize) else {
            return reply;
        };
        let keep = replayable(cache, ops) && reply.is_some();
        held.phase = finished(serial, keep, ops);
        match held.record.as_mut() {
            Some(record) if keep => core::mem::replace(&mut record.reply, reply),
            _ => reply,
        }
    }

    /// Give up every cached reply of a session that is going.
    pub(crate) fn drain(self, replies: &mut Vec<T::Reply>) {
        replies.extend(
            self.slots
                .into_iter()
                .filter_map(|s| s.record.and_then(|r| r.reply)),
        );
    }

    pub(crate) fn running(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.phase, Phase::Running { .. }))
            .count()
    }

    pub(crate) fn bound(&self, conn: Conn) -> bool {
        self.conns.contains(&conn)
    }

    pub(crate) fn bind(&mut self, conn: Conn) {
        if !self.bound(conn) {
            if self.conns.len() == MAX_CONNS {
                self.conns.remove(0);
            }
            self.conns.push(conn);
        }
    }

    pub(crate) fn unbind(&mut self, conn: Conn) {
        self.conns.retain(|c| *c != conn);
        if self.back == Some(conn) {
            self.back = None;
            self.callback_down = true;
        }
    }

    /// The memory the session reserves.
    pub(crate) fn bytes(&self) -> usize {
        SESSION_BYTES + self.slots.len() * SLOT_BYTES
    }
}

impl<T: Types> Weigh for Session<T> {
    type By = ClientId;
    fn weight(&self) -> usize {
        self.bytes()
    }
    fn by(&self) -> [Option<ClientId>; 2] {
        [Some(self.client), None]
    }
}

impl<T: Types> State<T> {
    /// SEQUENCE, or the framing of a request without one. An admitted request
    /// holds its slot and its client's lease until `complete`.
    pub fn admit(&mut self, now: u64, arrival: Arrival) -> (Admission<T>, Outcome<T>) {
        let mut released = Outcome::default();
        let (key, serial, pinned, admitted) = match arrival.sequence {
            None => {
                if arrival.ops != 1 {
                    return (Admission::Refused(Status::NotOnlyOp), released);
                }
                let key = Key::Bare(arrival.conn);
                if self.requests.get(key).is_some() || self.bare_running() >= self.limits.bare {
                    return (Admission::Refused(Status::Delay), released);
                }
                (key, 0, None, None)
            }
            Some(sequence) => match self.sequence(now, &arrival, sequence, &mut released.replies) {
                Ok(admitted) => (
                    Key::Slot(sequence.session, sequence.slot),
                    sequence.serial,
                    Some(admitted.client),
                    Some(admitted),
                ),
                Err(answer) => return (answer, released),
            },
        };
        if let Some(c) = pinned.and_then(|id| self.clients.get_mut(id)) {
            c.running = c.running.saturating_add(1);
        }
        let principal = arrival.caller.principal.clone();
        let req = Request {
            conn: arrival.conn,
            caller: arrival.caller,
            sequence: arrival.sequence,
            count: arrival.ops,
            op: None,
            stage: Stage::Start,
            restarts: 0,
            holds: Vec::new(),
            queued: Vec::new(),
            charged: None,
            node_charged: false,
            promoted: false,
            pinned,
        };
        // Bounded by the slots of the sessions and `Limits::bare`: the table
        // cannot be full here.
        if self.requests.insert(key, &principal, req).is_err() {
            return (Admission::Refused(Status::Delay), released);
        }
        let handle = Handle(RequestId { key, serial });
        (Admission::Run(handle, admitted), released)
    }

    fn bare_running(&self) -> usize {
        self.requests.by(&()).count()
    }

    /// RFC 8881 §8.3: a successful SEQUENCE renews the lease. A courtesy
    /// client resumes with the state it held.
    pub(super) fn renew(&mut self, now: u64, client: ClientId) {
        if let Some(c) = self.clients.get_mut(client) {
            c.standing = courtesy::step(c.standing, courtesy::Event::Renewed, now).standing;
            c.renewed = now;
        }
    }

    /// Decide what the slot says. `Ok` when the request must run; an error
    /// from SEQUENCE changes nothing (§2.10.6.1.2).
    fn sequence(
        &mut self,
        now: u64,
        arrival: &Arrival,
        sequence: Sequence,
        replies: &mut Vec<T::Reply>,
    ) -> Result<Admitted, Admission<T>> {
        //= rfc8881.txt#section-2.10.6.1.2
        //# Any time SEQUENCE or CB_SEQUENCE returns an error, the sequence ID of
        //# the slot MUST NOT change.
        let refused = |status| Err(Admission::Refused(status));
        //= rfc8881.txt#section-2.10.6.1.2
        //# The replier MUST NOT modify the reply
        //# cache entry for the slot whenever an error is returned from SEQUENCE
        //# or CB_SEQUENCE.
        let Sequence {
            session,
            slot,
            serial,
            ..
        } = sequence;
        let Some(s) = self.sessions.get(session).filter(|s| s.live) else {
            return refused(Status::BadSession);
        };
        let (client, fore) = (s.client, s.fore);
        //= rfc8881.txt#section-18.36.3
        //# If a requester sends a
        //# request that exceeds ca_maxrequestsize, the error
        //# NFS4ERR_REQ_TOO_BIG will be returned per the description in
        //# Section 2.10.6.4.
        match admit_request(
            arrival.ops,
            arrival.bytes,
            0,
            MAX_OPS.min(fore.ops),
            fore.request,
        ) {
            Ok(()) => {}
            Err(_) if arrival.ops > MAX_OPS.min(fore.ops) => return refused(Status::TooManyOps),
            //= rfc8881.txt#section-2.10.6.4
            //# The replier SHOULD set NFS4ERR_REQ_TOO_BIG on
            //# the operation that exceeds ca_maxrequestsize.
            Err(_) => return refused(Status::ReqTooBig),
        }
        // While the record is being rewritten a client that lapsed can neither
        // resume nor be told it is gone. A live client's own record may be on
        // its way to disk: its requests run, and one that needs the record
        // waits for it (§15.1.1.3 DELAY makes a Linux client sleep 15 s here).
        #[cfg(not(feature = "mut_resume_while_recording"))]
        if self.clients.get(client).is_some_and(|c| {
            let own = matches!(c.busy, Some(Busy::Writing(Some(_))));
            c.busy.is_some() && (!own || self.lapsed(c, now))
        }) {
            return refused(Status::Delay);
        }
        let at = slot as usize;
        let Some(held) = s.slots.get(at) else {
            return refused(Status::BadSlot);
        };
        let same = held.record.as_ref().map_or(
            Retry {
                request: false,
                caller: false,
            },
            |r| Retry {
                request: r.identity == arrival.identity,
                caller: cfg!(feature = "mut_cache_ignores_caller") || r.caller == arrival.caller,
            },
        );
        //= rfc8881.txt#section-2.10.6.1.3
        //# Whether or not the requester requests the reply to be cached has no effect
        //# on the slot processing.
        let verdict = decide(held.phase, serial, same);
        #[cfg(feature = "mut_retry_runs_again")]
        let verdict = if verdict == Verdict::Delay {
            Verdict::Run
        } else {
            verdict
        };
        let cached = match verdict {
            Verdict::Run | Verdict::RetryUncached => None,
            Verdict::Replay => held.record.as_ref().and_then(|r| r.reply.clone()),
            // RFC 8881 §2.10.6.2: "The replier SHOULD deal with the issue by
            // returning NFS4ERR_DELAY as the reply to SEQUENCE".
            Verdict::Delay => return refused(Status::Delay),
            Verdict::FalseRetry => return refused(Status::SeqFalseRetry),
            Verdict::Misordered => return refused(Status::SeqMisordered),
            Verdict::Retired => return refused(Status::BadSlot),
        };
        if verdict == Verdict::Run
            && slot > sequence.highest_granted
            && !cfg!(feature = "mut_window_ignored")
        {
            // A new sequence ID proves the client has the old reply.
            if let Some(held) = self
                .sessions
                .get_mut(session)
                .and_then(|s| s.slots.get_mut(at))
            {
                held.phase = Phase::Retired;
                replies.extend(held.record.take().and_then(|r| r.reply));
            }
            return refused(Status::BadSlot);
        }
        if verdict == Verdict::Run
            && let Some(status) = sequence.refuse_run
        {
            #[cfg(feature = "mut_refusal_spends_serial")]
            if let Some(held) = self
                .sessions
                .get_mut(session)
                .and_then(|s| s.slots.get_mut(at))
            {
                held.phase = finished(serial, false, 2);
            }
            return refused(status);
        }
        self.renew(now, client);
        let run = verdict == Verdict::Run;
        if let Some(s) = self.sessions.get_mut(session) {
            s.bind(arrival.conn);
            if run && let Some(held) = s.slots.get_mut(at) {
                held.phase = started(serial);
                let record = Record {
                    identity: arrival.identity.clone(),
                    caller: arrival.caller.clone(),
                    reply: None,
                };
                replies.extend(held.record.replace(record).and_then(|r| r.reply));
            }
        }
        if run {
            return Ok(Admitted { client, fore });
        }
        let flags = self.flags(client, session);
        Err(match cached {
            Some(reply) => Admission::Replay { reply, flags },
            None => Admission::Uncached(flags),
        })
    }

    /// A live session: its client, fore and back channels and callback.
    pub fn session(&self, id: SessionId) -> Option<SessionView<'_, T>> {
        let s = self.sessions.get(id).filter(|s| s.live)?;
        Some(SessionView {
            client: s.client,
            fore: s.fore,
            back: s.back_channel,
            callback: &s.callback,
        })
    }

    /// CB_RECALL_SLOT (§§2.10.6.1, 20.8): whether no slot above `highest`
    /// runs, and with `release`, when the client has seen that it may no
    /// longer use them, give their memory back. A request on a released slot
    /// is BADSLOT. The replies are to be dropped after unlocking.
    pub fn recall_slots(
        &mut self,
        session: SessionId,
        highest: u32,
        release: bool,
    ) -> (bool, Vec<T::Reply>) {
        let mut replies = Vec::new();
        let keep = (highest as usize).saturating_add(1);
        let idle = self.sessions.get(session).is_some_and(|s| {
            !s.slots
                .iter()
                .skip(keep)
                .any(|slot| matches!(slot.phase, Phase::Running { .. }))
        });
        let idle = idle || cfg!(feature = "mut_recall_running");
        if idle && release {
            self.sessions.shrink(session, |s| {
                if keep < s.slots.len() {
                    replies.extend(
                        s.slots
                            .drain(keep..)
                            .filter_map(|slot| slot.record.and_then(|r| r.reply)),
                    );
                    s.slots.shrink_to_fit();
                }
            });
        }
        (idle, replies)
    }

    /// `sr_status_flags` for a request, as they are now.
    pub fn status_flags(&self, handle: &Handle) -> Flags {
        let client = self.client_of(handle.0.key);
        match (client, handle.0.key) {
            (Some(client), Key::Slot(session, _)) => self.flags(client, session),
            _ => Flags::default(),
        }
    }

    fn flags(&self, client: ClientId, session: SessionId) -> Flags {
        Flags {
            revoked: self.has_revoked(client),
            reclaim_needed: self.reclaim_needed(client),
            callback_down: self.sessions.get(session).is_some_and(|s| s.callback_down),
        }
    }

    pub(crate) fn unbind(&mut self, conn: Conn) {
        let ids: Vec<_> = self.sessions.iter().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(s) = self.sessions.get_mut(id) {
                s.unbind(conn);
            }
        }
    }

    /// Test the backchannel. No request waits for the answer: it, or its
    /// timeout, arrives as an event.
    pub(super) fn probe(&mut self, ctx: &mut Ctx<T>, id: SessionId) {
        if let Some(s) = self.sessions.get_mut(id)
            && let Some(conn) = s.back
            && !s.probing
        {
            s.probing = true;
            let work = Work::Probe {
                session: id,
                conn,
                callback: s.callback.clone(),
            };
            ctx.plan(work, Owner::Session(id, conn));
        }
    }

    pub(crate) fn probed(&mut self, ctx: &mut Ctx<T>, id: SessionId, conn: Conn, done: Done<T>) {
        let Some(s) = self.sessions.get_mut(id) else {
            return;
        };
        s.probing = false;
        if s.back == Some(conn) {
            s.callback_down = !matches!(done, Done::Ok);
        } else {
            // Moved while the probe ran: try the new one.
            self.probe(ctx, id);
        }
    }
}
