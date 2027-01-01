//! What is said on one connection and what each answer means, with no I/O:
//! [`Talk::turn`] makes the records that are owed now and [`Talk::received`]
//! takes one of the server's.
//!
//! What is out is forgotten with its connection, and asked again from the
//! kernel's due list. What must not be forgotten (a grant to give back) stays.
mod late;
mod leaving;
pub(super) mod named;

use super::{
    Adoption, Ended, File, Host, Identity, Placed,
    recover::{Recovering, Redoing, Step},
    rpc,
};
use crate::{
    log,
    owner::Owner,
    probe::{self, Lent, Sent},
    tree::Handle,
};
use glidenfs_kernels::ownership::{
    GrantId, Millis, Position,
    holder::{
        Clock, Due, Event, Room, Tell, Times, adopt_turn, hello_again, link_sends, log_end,
        never_named, next_due, renewal, rolled_back, synced_events, welcome, word_stands,
    },
    room::Disk,
};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{
        self as wire, ADOPTS, AdoptArgs, AdoptLock, AdoptOpen, Adopted, Answer, Applied, Apply,
        ApplyArgs, Boot, FindArgs, Found, GrantArgs, Granted, Hello, HelloArgs, List, Object, Redo,
        ReleaseArgs, Released, RenewArgs, Renewed, Seq, SessionId, SyncArgs, Synced, procedure,
    },
    status::{ACCESS, BAD_SESSION, DEAD_SESSION, DELAY, STALE},
    xdr::{Input, Status},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io,
    time::{Duration, Instant},
};

/// Changes put on the wire before the sender looks again for a recall.
const BATCH: u64 = 64;
/// The first and the longest wait after the server said "not now".
const HOLD_MS: u64 = 10;
const LONGEST_HOLD_MS: u64 = 1_000;
/// Changes unanswered this long after the last reply are sent again.
const RESEND_MS: u64 = 1_000;
/// A call unanswered this long, with nothing else heard either or with a call
/// sent after it answered, means a new connection. Twice as long after each, up
/// to a lease, until the changes and syncs out are all answered: a server that
/// is only slow is not asked afresh for ever.
pub(crate) const SILENCE: Duration = Duration::from_secs(30);
/// The longest the sender sleeps: what else it watches (silence, the clock's
/// generation, the session) is coarser than this.
const IDLE: Duration = Duration::from_secs(1);
/// How long the platform may take to say what a changed generation was before
/// the holder takes itself for a copy. Nothing is answered alone or sent while
/// it is waited for.
const WORD: Duration = Duration::from_secs(5);

/// What to do with the connection.
pub(super) enum Turn {
    /// Write these, in order.
    Send(Vec<Vec<u8>>),
    /// The server has stopped answering.
    Silent,
    /// HELLO is to be said again, on a new connection ([`hello_again`]).
    Anew,
}

/// A call that is out.
enum Asked {
    Hello(SessionId),
    Find,
    /// The change at this position, sent in this pass over the log.
    Apply {
        number: GrantId,
        pass: u32,
        /// Where the change is, if it makes an object.
        create: Option<Position>,
    },
    Sync,
    Adopt {
        number: GrantId,
    },
    Release {
        number: GrantId,
    },
    Renew {
        sent: Millis,
        generation: u64,
    },
    Grant {
        folder: Handle,
        sent: Millis,
        generation: u64,
        /// What was durable when it was asked.
        base: Position,
    },
    Sleep,
    Woke,
}

/// A call on the wire.
struct Call {
    asked: Asked,
    sent: Instant,
}

fn number(session: SessionId) -> u128 {
    u128::from_be_bytes(session.0)
}

/// Whether xid `a` was given after `b`. Xids wrap.
fn after(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

/// A page of opens and locks on its way, and those still to go.
struct Adopting {
    number: GrantId,
    opens: VecDeque<super::LocalOpen>,
    locks: VecDeque<AdoptLock>,
    /// A page is out.
    out: bool,
}

/// Where this connection stands with HELLO.
#[derive(Default)]
enum Greeting {
    /// HELLO is to be said.
    #[default]
    Unsaid,
    /// HELLO waits for the boot number to be on disk.
    Unrecorded,
    /// HELLO is out.
    Said,
    /// HELLO was answered with a failure: a failed owner's grants are dropped
    /// with it.
    Dropped,
    /// HELLO was answered: what the server holds is known, and the handles the
    /// log lacks are asked for before anything of the log is sent.
    Finding(Box<Recovering>),
    /// The log is sent; a server that read it from its disk is told with each
    /// change what a repeat needs.
    Greeted(Option<Box<Redoing>>),
    /// The server said it does not know who calls: a new connection is made.
    /// `greeted`: HELLO had been answered.
    Unheard { greeted: bool },
}

impl Greeting {
    /// The server has said what it holds of this owner.
    fn greeted(&self) -> bool {
        matches!(
            self,
            Self::Finding(_) | Self::Greeted(_) | Self::Unheard { greeted: true }
        )
    }

    /// HELLO went out, so another session means it is to be said again.
    fn said(&self) -> bool {
        matches!(
            self,
            Self::Said | Self::Dropped | Self::Finding(_) | Self::Greeted(_)
        )
    }

    /// HELLO was answered. A connection that is unheard stays so.
    fn greet(&mut self, recovering: Option<Box<Recovering>>) {
        match self {
            Self::Unheard { greeted } => *greeted = true,
            _ => *self = recovering.map_or(Self::Greeted(None), Self::Finding),
        }
    }

    /// HELLO was refused for now: said again, unless another was answered.
    fn refused(&mut self) {
        if matches!(self, Self::Said) {
            *self = Self::Unsaid;
        }
    }

    fn unheard(&mut self) {
        let greeted = self.greeted();
        *self = Self::Unheard { greeted };
    }

    /// HELLO is to be said once more.
    fn again(&mut self) {
        match self {
            Self::Unheard { greeted } => *greeted = false,
            _ => *self = Self::Unsaid,
        }
    }
}

/// What the link is for. It only ever moves down this list.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Purpose {
    Serving,
    /// The mount is gone: every grant goes back.
    Leaving,
    /// The owner id is given up ([`leaving`]).
    GivenUp,
}

/// What is out, and what was learnt, on one connection: a new one starts with
/// none of it.
#[derive(Default)]
struct Connection {
    greeting: Greeting,
    /// The log is on the wire up to here.
    sent: u64,
    applies_out: usize,
    syncing: bool,
    renewing: bool,
    adopting: Option<Adopting>,
    /// The grant whose ADOPT was last refused: the next one's turn is first.
    put_off: Option<GrantId>,
    released_out: BTreeSet<GrantId>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sleep {
    #[default]
    Awake,
    /// SLEEP is to be said.
    Due,
    Said,
    /// The server has taken it.
    Heard,
    /// WOKE is to be said.
    Waking,
}

pub(super) struct Talk {
    identity: Identity,
    ended: Option<Ended>,
    xid: u32,
    asked: HashMap<u32, Call>,
    /// The latest call answered, on this connection.
    answered: u32,
    /// How long a call is waited for now.
    patience: Duration,
    /// The first wait for an answer, before a silence has made it longer.
    first: Duration,
    /// Records ready: answers to the server's calls.
    ready: Vec<Vec<u8>>,
    /// Starts anew with every connection.
    on: Connection,
    /// The session HELLO was last said with.
    said: Option<SessionId>,
    /// Rises when the log is sent again from further back: the replies of the
    /// pass before are not acted on a second time.
    pass: u32,
    /// The last entry whose file was looked up for the server.
    looked: Option<Position>,
    /// The entries whose file the server no longer has: each is sent as a
    /// change of nothing, so that the log goes on past it.
    skipped: BTreeSet<Position>,
    applied_heard: Millis,
    /// Grants to tell the server are given back, until it says it heard.
    releasing: BTreeSet<GrantId>,
    /// The grants the server says this owner has.
    given: BTreeSet<GrantId>,
    purpose: Purpose,
    wanted: VecDeque<Handle>,
    sleep: Sleep,
    /// A generation the holder was not told about, and since when.
    unworded: Option<(u64, Instant)>,
    /// When each grant kept too long was last said to be ([`late`]).
    late: BTreeMap<GrantId, Millis>,
    hold_until: Millis,
    hold_ms: u64,
    /// Since the oldest call out, or the last reply.
    heard: Instant,
    /// Events given so far: each moves the owner's count once.
    events: u64,
    /// Turns the sender has taken and written out: what a test that expects
    /// silence waits for.
    #[cfg(test)]
    pub(super) turns: u32,
}

fn bad(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

fn coded<T>(result: glidenfs_wire::xdr::Coded<T>) -> io::Result<T> {
    result.map_err(|_malformed| bad("a message that does not decode"))
}

/// The whole of `results` as the answer of one procedure.
fn answer<'a, T: Xdr<'a>>(results: &'a [u8]) -> io::Result<Answer<T>> {
    let mut x = Input(results);
    let answer = coded(Answer::decode(&mut x))?;
    coded(x.end())?;
    Ok(answer)
}

fn handle_of(bytes: &[u8]) -> io::Result<Handle> {
    let handle = <[u8; 16]>::try_from(bytes).ok();
    handle
        .map(Handle)
        .ok_or_else(|| bad("a handle of another length"))
}

fn wire_position(boot: u64, seq: Position) -> wire::Position {
    wire::Position {
        boot: Boot(boot),
        seq: Seq(seq.0),
    }
}

fn wire_grants(
    numbers: impl Iterator<Item = GrantId>,
) -> io::Result<List<wire::GrantId, { wire::GRANTS }>> {
    let all = numbers.map(|n| wire::GrantId(n.0)).collect();
    List::new(all).ok_or_else(|| bad("more grants than an export has"))
}

fn adopt_open(open: &super::LocalOpen) -> AdoptOpen<'_> {
    let file = match &open.file {
        File::Held(handle) => Object::Held {
            handle: Bytes(&handle.0),
        },
        File::Made(id) => Object::Created { id: *id },
    };
    AdoptOpen {
        id: open.id,
        file,
        access: open.access,
    }
}

impl Talk {
    /// Calls composed so far.
    #[cfg(test)]
    pub(super) fn calls(&self) -> u32 {
        self.xid
    }

    pub(super) fn new(identity: Identity, first: Duration) -> Self {
        Self {
            identity,
            ended: None,
            xid: 0,
            asked: HashMap::new(),
            answered: 0,
            patience: first,
            first,
            #[cfg(test)]
            turns: 0,
            ready: Vec::new(),
            on: Connection::default(),
            said: None,
            pass: 0,
            looked: None,
            skipped: BTreeSet::new(),
            applied_heard: Millis(0),
            releasing: BTreeSet::new(),
            given: BTreeSet::new(),
            purpose: Purpose::Serving,
            wanted: VecDeque::new(),
            sleep: Sleep::Awake,
            unworded: None,
            late: BTreeMap::new(),
            hold_until: Millis(0),
            hold_ms: HOLD_MS,
            heard: Instant::now(),
            events: 0,
        }
    }

    pub(super) fn events(&self) -> u64 {
        self.events
    }

    pub(super) fn ask(&mut self, folder: Handle) {
        if !self.wanted.contains(&folder) {
            self.wanted.push_back(folder);
        }
    }

    /// Whether a GRANT of `folder` is to be sent or is out.
    pub(super) fn asking(&self, folder: Handle) -> bool {
        let out =
            |call: &Call| matches!(call.asked, Asked::Grant { folder: of, .. } if of == folder);
        self.wanted.contains(&folder) || self.asked.values().any(out)
    }

    pub(super) fn sleep(&mut self) {
        self.sleep = Sleep::Due;
    }

    /// The server has heard of the sleep and has every grant back, also one it
    /// gave while the word was on its way.
    pub(super) fn slept(&self) -> bool {
        self.sleep == Sleep::Heard && self.on.greeting.greeted() && self.nothing_lent()
    }

    pub(super) fn woke(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        copy: bool,
        about: Option<u64>,
    ) -> io::Result<()> {
        // The holder takes the word at this reading of the clock: a restore
        // after it is one nobody has spoken of.
        let clock = host.clock();
        if !word_stands(copy, about, clock.generation) {
            return Err(io::Error::other(
                "the platform's word was said about an earlier restore",
            ));
        }
        // On disk first: a process that starts after this one must not speak
        // as the original either.
        if copy {
            owner.disown()?;
        }
        self.sleep = if copy { Sleep::Awake } else { Sleep::Waking };
        // Before the event lets anything go on.
        if copy {
            host.copied();
        }
        self.event_at(owner, Event::Woke { copy }, clock)
    }

    /// A connection was made: nothing is out on it.
    pub(super) fn connected(&mut self) {
        probe::lent(&Lent::Connected);
        self.asked.clear();
        self.answered = self.xid;
        self.ready.clear();
        self.on = Connection::default();
        self.pass = self.pass.wrapping_add(1);
        self.hold_until = Millis(0);
        self.hold_ms = HOLD_MS;
        self.heard = Instant::now();
        // What was said of sleep may be lost: say it again.
        if self.sleep == Sleep::Said {
            self.sleep = Sleep::Due;
        }
    }

    /// Give the kernel an event and do what it says.
    pub(super) fn event(&mut self, owner: &Owner, host: &dyn Host, event: Event) -> io::Result<()> {
        let clock = host.clock();
        self.event_at(owner, event, clock)
    }

    fn event_at(&mut self, owner: &Owner, event: Event, clock: Clock) -> io::Result<()> {
        self.events += 1;
        if let Event::Stale { number } = &event {
            self.given.remove(number);
        }
        match owner.event(event, clock)? {
            Tell::Done => {}
            Tell::Release { number } => {
                self.releasing.insert(number);
            }
            Tell::NewOwner => self.ended = Some(Ended::NewOwner),
        }
        Ok(())
    }

    fn call<'a>(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        procedure: u32,
        args: &impl Xdr<'a>,
        asked: Asked,
    ) -> io::Result<()> {
        let xid = self.xid.wrapping_add(1);
        let record = coded(rpc::call(xid, &self.identity.cred, procedure, args))?;
        self.send(out, xid, record, asked);
        Ok(())
    }

    /// The record of `xid` is out.
    fn send(&mut self, out: &mut Vec<Vec<u8>>, xid: u32, record: Vec<u8>, asked: Asked) {
        if self.asked.is_empty() {
            self.heard = Instant::now();
        }
        self.xid = xid;
        out.push(record);
        self.put_out(asked);
    }

    /// The call just composed is out.
    fn put_out(&mut self, asked: Asked) {
        probe::lent(&Lent::Sent(match &asked {
            Asked::Hello(_) => Sent::Hello,
            Asked::Find => Sent::Find,
            Asked::Apply { number, .. } => Sent::Apply { number: *number },
            Asked::Sync => Sent::Sync,
            Asked::Adopt { number } => Sent::Adopt { number: *number },
            Asked::Release { number } => Sent::Release { number: *number },
            Asked::Renew { .. } => Sent::Renew,
            Asked::Grant { .. } => Sent::Grant,
            Asked::Sleep => Sent::Sleep,
            Asked::Woke => Sent::Woke,
        }));
        let call = Call {
            asked,
            sent: Instant::now(),
        };
        self.asked.insert(self.xid, call);
    }

    /// Whether the server has stopped answering: altogether, or one call that
    /// it has since answered past. A call lost on the way is noticed only
    /// here: what it was to do is not asked again while it is out.
    fn silent(&self) -> bool {
        !self.asked.is_empty()
            && (self.heard.elapsed() >= self.patience
                || self.asked.iter().any(|(xid, call)| {
                    after(self.answered, *xid) && call.sent.elapsed() >= self.patience
                }))
    }

    /// The next connection waits longer. Said the first time.
    fn wait_longer(&mut self, lease: Duration) {
        if self.patience == self.first {
            log(format_args!(
                "owner link: a call is unanswered after {} s: it is asked again, and waited for longer",
                self.first.as_secs()
            ));
        }
        self.patience = (self.patience * 2).min(lease.max(self.first));
    }

    /// The server said not now.
    fn hold(&mut self, now: Millis) {
        self.hold_until = Millis(now.0.saturating_add(self.hold_ms));
        self.hold_ms = (self.hold_ms * 2).min(LONGEST_HOLD_MS);
    }

    /// Send the log again from where the server is.
    fn rewind(&mut self) {
        self.on.sent = 0;
        self.pass = self.pass.wrapping_add(1);
    }

    /// How long the sender may sleep if nothing happens: until the kernel's
    /// due list or one of the link's own deadlines moves with time.
    pub(super) fn sleeps(&self, owner: &Owner, host: &dyn Host) -> Duration {
        // HELLO is due all along: tried again, not spun on.
        if matches!(self.on.greeting, Greeting::Unrecorded) {
            return IDLE;
        }
        let clock = host.clock();
        let due = owner.holder(|h| next_due(h, clock));
        let held = (clock.now < self.hold_until).then_some(self.hold_until);
        let at = due.into_iter().chain(held).min();
        let left = at.map_or(IDLE, |at| {
            Duration::from_millis(at.0.saturating_sub(clock.now.0))
        });
        left.min(IDLE)
    }

    /// What is owed now.
    pub(super) fn turn(&mut self, owner: &Owner, host: &dyn Host) -> io::Result<Turn> {
        if self.silent() {
            let lease = owner.holder(|h| h.lease);
            self.wait_longer(Duration::from_millis(lease.0));
            return Ok(Turn::Silent);
        }
        let clock = host.clock();
        let (generation, boot, base) = owner.holder(|h| (h.generation, h.boot, h.base));
        // Restored or copied, and nobody has said which: not a byte.
        if clock.generation != generation {
            self.unworded(owner, host, clock.generation)?;
            return Ok(Turn::Send(Vec::new()));
        }
        self.say_late(owner, clock.now);
        let mut out = std::mem::take(&mut self.ready);
        if self.ended.is_some() || clock.now < self.hold_until {
            return Ok(Turn::Send(out));
        }
        let Some(session) = host.session() else {
            return Ok(Turn::Send(out));
        };
        let moved = |said| hello_again(number(said), number(session), None);
        if self.on.greeting.said() && self.said.is_some_and(moved) {
            return Ok(Turn::Anew);
        }
        match self.on.greeting {
            Greeting::Unheard { .. } => return Ok(Turn::Anew),
            Greeting::Unsaid | Greeting::Unrecorded => {
                // Never a number that another mount could take again.
                if owner.named() {
                    self.hello(&mut out, owner, session)?;
                } else {
                    self.on.greeting = Greeting::Unrecorded;
                }
                return Ok(Turn::Send(out));
            }
            Greeting::Said | Greeting::Dropped => return Ok(Turn::Send(out)),
            Greeting::Finding(_) | Greeting::Greeted(_) => {}
        }
        let said_reclaimed = |reclaimed| Lent::Turn {
            owner: u128::from_be_bytes(self.identity.owner.0),
            reclaimed,
            given_up: self.purpose == Purpose::GivenUp,
        };
        if probe::watched() {
            probe::lent(&said_reclaimed(host.reclaimed()));
        }
        if self.purpose == Purpose::GivenUp {
            // Nothing is borrowed for an id that is going.
            self.wanted.clear();
            self.asks(&mut out, host, session, clock, base)?;
            return Ok(Turn::Send(out));
        }
        if !self.recover(&mut out, owner, session)? {
            return Ok(Turn::Send(out));
        }
        if self.purpose == Purpose::Leaving {
            self.hand_back(owner, host)?;
        }
        let reclaimed = host.reclaimed();
        let dues = owner.due(clock);
        // One ADOPT at a time, and by turns.
        let turn = adopt_turn(&dues, self.on.put_off);
        for due in dues.iter().copied() {
            // The lease runs meanwhile.
            if !link_sends(reclaimed, Some(due)) {
                continue;
            }
            match due {
                // Said when the connection is made.
                Due::Hello { .. } => {}
                Due::Entries { from, upto } => {
                    self.entries(&mut out, owner, session, clock.now, (from, upto))?;
                }
                Due::Sync { upto, .. } => self.sync(&mut out, session, boot.0, upto)?,
                Due::Drain { number } => {
                    if !host.drain(number) {
                        self.event(owner, host, Event::Drained { number })?;
                    }
                }
                Due::Adopt { number } => {
                    if self.on.adopting.is_some() || turn == Some(number) {
                        self.adopt(&mut out, owner, host, session, number)?;
                    }
                }
                Due::GiveBack { number } => {
                    self.event(owner, host, Event::GiveBack { number })?;
                }
                Due::Renew if !self.on.renewing => {
                    let grants =
                        owner.holder(|h| wire_grants(h.grants.iter().map(|g| g.number)))?;
                    let args = RenewArgs { session, grants };
                    let asked = Asked::Renew {
                        sent: clock.now,
                        generation: clock.generation,
                    };
                    self.call(&mut out, procedure::RENEW, &args, asked)?;
                    self.on.renewing = true;
                }
                Due::Renew => {}
            }
        }
        if link_sends(reclaimed, None) {
            self.asks(&mut out, host, session, clock, base)?;
        }
        Ok(Turn::Send(out))
    }

    /// The generation moved. If the platform does not say what that was, this
    /// is a copy: the safe word, which only costs what was unsent.
    pub(super) fn unworded(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        moved: u64,
    ) -> io::Result<()> {
        match self.unworded {
            Some((generation, since)) if generation == moved => {
                if since.elapsed() >= WORD {
                    log(format_args!(
                        "owner link: restored or copied, and no word in {} s: taken for a copy",
                        WORD.as_secs()
                    ));
                    self.woke(owner, host, true, None)?;
                }
            }
            _ => {
                self.unworded = Some((moved, Instant::now()));
                owner.stopped();
            }
        }
        Ok(())
    }

    fn hello(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        owner: &Owner,
        session: SessionId,
    ) -> io::Result<()> {
        let at = owner.holder(|h| {
            let end = log_end(h);
            wire_position(h.boot.0, end)
        });
        let args = HelloArgs {
            version: wire::VERSION,
            session,
            owner: self.identity.owner,
            at,
        };
        self.call(out, procedure::HELLO, &args, Asked::Hello(session))?;
        self.on.greeting = Greeting::Said;
        self.said = Some(session);
        Ok(())
    }

    /// Send the next page of FIND where one is owed. True: the log may be
    /// sent.
    fn recover(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        owner: &Owner,
        session: SessionId,
    ) -> io::Result<bool> {
        let Greeting::Finding(recovering) = &mut self.on.greeting else {
            return Ok(true);
        };
        match recovering.step(owner)? {
            Step::Wait => Ok(false),
            Step::Ask(items) => {
                let sought = items.iter().map(|item| item.sought());
                let sought = sought.collect::<io::Result<Vec<_>>>()?;
                let items = List::new(sought).ok_or_else(|| bad("a page too long"))?;
                let args = FindArgs { session, items };
                self.call(out, procedure::FIND, &args, Asked::Find)?;
                Ok(false)
            }
            Step::Done(redoing) => {
                // A create FIND did not find holds the holder's position short
                // of it: it is sent again, and that answer ends the wait.
                self.on.greeting = Greeting::Greeted(redoing.map(Box::new));
                Ok(true)
            }
        }
    }

    fn found(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        results: &[u8],
        now: Millis,
    ) -> io::Result<()> {
        let Greeting::Finding(recovering) = &mut self.on.greeting else {
            return Ok(());
        };
        match answer::<Found<'_>>(results)? {
            Answer::Done(found) => {
                let handles = found
                    .handles
                    .iter()
                    .map(|handle| handle.map(|h| handle_of(h.0)).transpose());
                let made = recovering.found(&handles.collect::<io::Result<Vec<_>>>()?)?;
                self.hold_ms = HOLD_MS;
                owner.handles(&made, |old, new| host.rehandled(old, new))
            }
            Answer::Failed { .. } => self.event(owner, host, Event::Failed),
            Answer::Refused(status) => {
                recovering.not_taken();
                self.refused("FIND", status, now);
                Ok(())
            }
        }
    }

    /// The releases, grants asked for and sleep that are not the kernel's due.
    fn asks(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        host: &dyn Host,
        session: SessionId,
        clock: Clock,
        base: Position,
    ) -> io::Result<()> {
        let (now, generation) = (clock.now, clock.generation);
        let back: Vec<GrantId> = self
            .releasing
            .difference(&self.on.released_out)
            .copied()
            .collect();
        for number in back {
            let args = ReleaseArgs {
                session,
                grant: wire::GrantId(number.0),
            };
            self.call(out, procedure::RELEASE, &args, Asked::Release { number })?;
            self.on.released_out.insert(number);
        }
        match self.sleep {
            Sleep::Due => {
                self.call(out, procedure::SLEEP, &session, Asked::Sleep)?;
                self.sleep = Sleep::Said;
            }
            Sleep::Waking => {
                self.call(out, procedure::WOKE, &session, Asked::Woke)?;
                self.sleep = Sleep::Awake;
            }
            Sleep::Awake => {
                // One at a time, none while a grant is on its way back, and
                // none that what was lent meanwhile covers: the server lends
                // a folder above the one named, and would refuse each as our
                // own.
                let grant = |call: &Call| matches!(call.asked, Asked::Grant { .. });
                if self.releasing.is_empty()
                    && !self.asked.values().any(grant)
                    && let Some(folder) = std::iter::from_fn(|| self.wanted.pop_front())
                        .find(|folder| host.askable(*folder))
                {
                    let args = GrantArgs {
                        session,
                        handle: Bytes(&folder.0),
                    };
                    let asked = Asked::Grant {
                        folder,
                        sent: now,
                        generation,
                        base,
                    };
                    self.call(out, procedure::GRANT, &args, asked)?;
                }
            }
            Sleep::Said | Sleep::Heard => {}
        }
        Ok(())
    }

    fn entries(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        owner: &Owner,
        session: SessionId,
        now: Millis,
        (from, upto): (Position, Position),
    ) -> io::Result<()> {
        // All answered, yet the server is short of what was sent: a change
        // was lost on the way. Send from where it is.
        if self.on.applies_out == 0
            && from.0 <= self.on.sent
            && now.0 >= self.applied_heard.0.saturating_add(RESEND_MS)
        {
            self.rewind();
        }
        let start = from.0.max(self.on.sent.saturating_add(1));
        let end = upto.0.min(start.saturating_add(BATCH - 1));
        // A position is in the log of the boot that sends it: the server takes
        // no other, and an entry logged before a restart is sent by this one.
        let boot = owner.holder(|h| h.boot);
        for seq in start..=end {
            let Some(entry) = owner.entry(Position(seq))? else {
                return Err(bad("an entry that is due is not in the ring"));
            };
            let (time, mut change) = entry.change()?;
            if self.skipped.contains(&Position(seq)) {
                change = wire::Change::Skipped {};
            }
            // Past the window of a create not yet answered: its reply first.
            let Some(handles) = named::handles(owner, &change, Position(seq)) else {
                break;
            };
            let change = named::by_handle(change, &handles);
            let redo = match &self.on.greeting {
                Greeting::Greeted(Some(redoing)) => redoing.redo(Position(seq), &change),
                _ => Redo::Run {},
            };
            let number = entry.stamp.grant;
            let args = ApplyArgs {
                session,
                grant: wire::GrantId(number.0),
                at: wire_position(boot.0, Position(seq)),
                time,
                change,
                redo,
            };
            let create = matches!(change, wire::Change::Create { .. }).then_some(Position(seq));
            let asked = Asked::Apply {
                number,
                pass: self.pass,
                create,
            };
            // Encoded before `self` is borrowed again: the decision borrows it.
            let xid = self.xid.wrapping_add(1);
            let record = coded(rpc::call(xid, &self.identity.cred, procedure::APPLY, &args))?;
            self.send(out, xid, record, asked);
            self.on.applies_out += 1;
            self.on.sent = seq;
        }
        Ok(())
    }

    fn sync(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        session: SessionId,
        boot: u64,
        upto: Position,
    ) -> io::Result<()> {
        if self.on.syncing {
            return Ok(());
        }
        let args = SyncArgs {
            session,
            upto: wire_position(boot, upto),
        };
        self.call(out, procedure::SYNC, &args, Asked::Sync)?;
        self.on.syncing = true;
        Ok(())
    }

    /// Give the server the next page of what `number` alone protects.
    fn adopt(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        owner: &Owner,
        host: &dyn Host,
        session: SessionId,
        number: GrantId,
    ) -> io::Result<()> {
        if self
            .on
            .adopting
            .as_ref()
            .is_some_and(|a| a.number != number)
        {
            // One at a time: its turn comes.
            return Ok(());
        }
        let adopting = self.on.adopting.get_or_insert_with(|| {
            let Adoption { opens, locks } = host.adoption(number);
            probe::lent(&Lent::Adoption {
                number,
                opens: opens.len(),
                locks: locks.len(),
            });
            Adopting {
                number,
                opens: opens.into(),
                locks: locks.into(),
                out: false,
            }
        });
        if adopting.out {
            return Ok(());
        }
        if adopting.opens.is_empty() && adopting.locks.is_empty() {
            self.on.adopting = None;
            return self.event(owner, host, Event::Adopted { number });
        }
        // Sent once the replies of what they are of are read.
        let mut next = adopting.opens.iter().take(ADOPTS);
        if next.any(|open| named::awaits_handle(owner, open)) {
            return Ok(());
        }
        for open in adopting.opens.iter_mut().take(ADOPTS) {
            named::open_by_handle(owner, open);
        }
        // Every open before a lock under it: locks start once no open is left.
        let opens: Vec<AdoptOpen<'_>> =
            adopting.opens.iter().take(ADOPTS).map(adopt_open).collect();
        let locks = if adopting.opens.len() <= ADOPTS {
            adopting.locks.iter().take(ADOPTS).copied().collect()
        } else {
            Vec::new()
        };
        let args = AdoptArgs {
            session,
            grant: wire::GrantId(number.0),
            opens: List::new(opens).ok_or_else(|| bad("a page too long"))?,
            locks: List::new(locks).ok_or_else(|| bad("a page too long"))?,
        };
        // Encoded before `self` is borrowed again.
        let xid = self.xid.wrapping_add(1);
        let record = coded(rpc::call(xid, &self.identity.cred, procedure::ADOPT, &args))?;
        adopting.out = true;
        self.send(out, xid, record, Asked::Adopt { number });
        Ok(())
    }

    /// Take one record of the server's.
    pub(super) fn received(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        record: &[u8],
    ) -> io::Result<()> {
        match coded(rpc::parse(record))? {
            rpc::Message::Call {
                xid,
                procedure,
                args,
            } => self.called(owner, host, xid, procedure, args),
            rpc::Message::Reply { xid, results } => {
                // A second reply to one call: nothing is waiting for it.
                let Some(Call { asked, .. }) = self.asked.remove(&xid) else {
                    return Ok(());
                };
                self.heard = Instant::now();
                if after(xid, self.answered) {
                    self.answered = xid;
                }
                let results = results.ok_or_else(|| bad("a call was not accepted"))?;
                // What a busy disk can make slow.
                let slow = matches!(asked, Asked::Apply { .. } | Asked::Sync | Asked::Find);
                self.replied(owner, host, asked, results)?;
                if slow && self.on.applies_out == 0 && !self.on.syncing {
                    self.patience = self.first;
                }
                Ok(())
            }
        }
    }

    fn called(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        xid: u32,
        procedure: u32,
        args: &[u8],
    ) -> io::Result<()> {
        let mut x = Input(args);
        match procedure {
            procedure::RECALL => {
                if self.purpose == Purpose::GivenUp {
                    self.left_recalled(args)?;
                    self.ready.push(coded(rpc::answer(xid))?);
                    return Ok(());
                }
                let recall = coded(wire::Recall::decode(&mut x))?;
                let number = GrantId(recall.grant.0);
                log(format_args!("lent: grant {} is asked back", number.0));
                self.event(owner, host, Event::Recalled { number })?;
            }
            procedure::PROCEED => {
                coded(wire::Proceed::decode(&mut x))?;
                self.hold_until = Millis(0);
                self.hold_ms = HOLD_MS;
                host.proceed();
            }
            _ => return Err(bad("a call this side does not serve")),
        }
        coded(x.end())?;
        self.ready.push(coded(rpc::answer(xid))?);
        Ok(())
    }

    fn replied(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        asked: Asked,
        results: &[u8],
    ) -> io::Result<()> {
        let now = host.clock().now;
        // The first word of an answer is its status.
        if !matches!(asked, Asked::Hello(_))
            && let Some(said) = self.said
            && let Ok(status) = Input(results).word().map(Status)
            && hello_again(number(said), number(said), Some(status.0))
        {
            // Nothing this connection says from here on is taken. What was
            // asked on it is asked again after HELLO.
            if status == BAD_SESSION || status == DEAD_SESSION {
                host.session_gone(said);
            }
            if matches!(asked, Asked::Woke) {
                self.sleep = Sleep::Waking;
            }
            self.on.greeting.unheard();
            return Ok(());
        }
        if self.purpose == Purpose::GivenUp {
            return self.left(host, asked, results, now);
        }
        match asked {
            Asked::Find => self.found(owner, host, results, now),
            Asked::Hello(session) => match answer::<Hello>(results)? {
                Answer::Done(hello) => self.welcomed(owner, host, hello),
                Answer::Failed { .. } => {
                    self.on.greeting = Greeting::Dropped;
                    self.given.clear();
                    self.releasing.clear();
                    self.event(owner, host, Event::Failed)
                }
                // NOT_YOURS.
                Answer::Refused(ACCESS) => {
                    // Nothing held under this id is ours to send: the kernel
                    // says what is lost, and the next link has another id.
                    self.releasing.clear();
                    self.given.clear();
                    self.event(owner, host, Event::Unknown)?;
                    self.ended = Some(Ended::NewOwner);
                    Ok(())
                }
                Answer::Refused(status) => {
                    if status == BAD_SESSION || status == DEAD_SESSION {
                        host.session_gone(session);
                    }
                    self.on.greeting.refused();
                    self.refused("HELLO", status, now);
                    Ok(())
                }
            },
            Asked::Apply {
                number,
                pass,
                create,
            } => {
                if pass == self.pass {
                    self.on.applies_out = self.on.applies_out.saturating_sub(1);
                    self.applied_heard = now;
                }
                match answer::<Apply<'_>>(results)? {
                    Answer::Done(Apply::Taken(applied)) => {
                        self.applied(owner, host, &applied, create)
                    }
                    // Of a pass already abandoned: that change was sent again.
                    Answer::Done(Apply::Unplaced { .. }) if pass != self.pass => Ok(()),
                    Answer::Done(Apply::Unplaced { at }) => {
                        let at = Position(at.seq.0);
                        // Looked up for this entry already and still not
                        // placed: again, but not at once.
                        let again = self.looked == Some(at);
                        match host.place(at)? {
                            // That file's loss, which the worker has told its
                            // programs, and no other's.
                            Placed::Nowhere => {
                                let done = owner.holder(|h| h.base);
                                self.skipped.retain(|skipped| *skipped > done);
                                self.skipped.insert(at);
                            }
                            Placed::Found if !again => self.looked = Some(at),
                            Placed::Found | Placed::Later => {
                                log(format_args!(
                                    "owner link: the server has not placed {} yet",
                                    at.0
                                ));
                                self.hold(now);
                            }
                        }
                        self.on.applies_out = 0;
                        self.rewind();
                        Ok(())
                    }
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed),
                    Answer::Refused(status) => {
                        if pass == self.pass {
                            self.on.applies_out = 0;
                            self.rewind();
                            self.refused("APPLY", status, now);
                        }
                        if status == STALE {
                            self.event(owner, host, Event::Stale { number })?;
                        }
                        Ok(())
                    }
                }
            }
            Asked::Sync => {
                self.on.syncing = false;
                match answer::<Synced>(results)? {
                    Answer::Done(synced) => self.synced(owner, host, &synced),
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed),
                    Answer::Refused(status) => {
                        self.refused("SYNC", status, now);
                        Ok(())
                    }
                }
            }
            Asked::Adopt { number } => self.page_adopted(owner, host, number, results, now),
            Asked::Release { number } => {
                self.on.released_out.remove(&number);
                match answer::<Released>(results)? {
                    // Also of a grant already gone.
                    Answer::Done(_) => {
                        self.releasing.remove(&number);
                        self.given.remove(&number);
                        Ok(())
                    }
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed),
                    Answer::Refused(status) => {
                        self.refused("RELEASE", status, now);
                        Ok(())
                    }
                }
            }
            Asked::Renew { sent, generation } => {
                self.on.renewing = false;
                match answer::<Renewed>(results)? {
                    Answer::Done(answer) => {
                        let recalled = answer.recalled.iter().map(|g| GrantId(g.0)).collect();
                        let stale = answer.stale.iter().map(|g| GrantId(g.0)).collect();
                        for event in renewal(&recalled, &stale, sent, generation) {
                            self.event(owner, host, event)?;
                        }
                        Ok(())
                    }
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed),
                    Answer::Refused(status) => {
                        self.refused("RENEW", status, now);
                        Ok(())
                    }
                }
            }
            Asked::Grant {
                folder,
                sent,
                generation,
                base,
            } => {
                match answer::<Option<Granted>>(results)? {
                    Answer::Done(Some(granted)) => {
                        if rolled_back(Position(granted.applied.seq.0), base) {
                            self.given.insert(GrantId(granted.grant.0));
                            return self.forgot(owner, host, granted.applied.seq.0, base);
                        }
                        self.granted(owner, host, folder, granted, sent, generation)
                    }
                    // Refused: carry on with plain NFS.
                    Answer::Done(None) => Ok(()),
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed),
                    Answer::Refused(status) => {
                        log(format_args!("owner link: GRANT refused: {}", status.0));
                        Ok(())
                    }
                }
            }
            Asked::Sleep => {
                match answer::<()>(results)? {
                    Answer::Done(()) => self.sleep = Sleep::Heard,
                    Answer::Refused(status) => {
                        self.sleep = Sleep::Due;
                        self.refused("SLEEP", status, now);
                    }
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed)?,
                }
                Ok(())
            }
            Asked::Woke => {
                match answer::<()>(results)? {
                    Answer::Done(()) => {}
                    Answer::Refused(status) => {
                        self.sleep = Sleep::Waking;
                        self.refused("WOKE", status, now);
                    }
                    Answer::Failed { .. } => self.event(owner, host, Event::Failed)?,
                }
                Ok(())
            }
        }
    }

    /// A refusal that is asked again later. Anything but "not now" and "gone"
    /// is logged.
    fn refused(&mut self, what: &str, status: Status, now: Millis) {
        if status != DELAY && status != STALE {
            log(format_args!("owner link: {what} refused: {}", status.0));
        }
        self.hold(now);
    }

    fn welcomed(&mut self, owner: &Owner, host: &dyn Host, hello: Hello) -> io::Result<()> {
        probe::lent(&Lent::Greeted);
        match hello {
            Hello::Version(version) => {
                self.ended = Some(Ended::Version(version));
                Ok(())
            }
            Hello::Unknown => {
                self.on.greeting.greet(None);
                self.releasing.clear();
                self.event(owner, host, Event::Unknown)
            }
            Hello::Welcome {
                applied,
                held,
                instance,
                mark,
            } => {
                let upto = Position(applied.seq.0);
                let listed: Vec<GrantId> = held.iter().map(|g| GrantId(g.0)).collect();
                let (events, base) = owner.holder(|h| (welcome(h, &listed, upto), h.base));
                // Before anything of the answer is taken: none of it is ours.
                if matches!(events.first(), Some(Event::Woke { copy: true })) {
                    log(format_args!(
                        "owner link: told same, but the server is ahead: taken for a copy"
                    ));
                    return self.woke(owner, host, true, None);
                }
                // Before the position is taken: what another instance said of
                // creates not yet durable is asked again.
                owner.met(instance);
                let lacks = mark.is_some() || !owner.state().unfound().is_empty();
                let recovering = lacks
                    .then(|| Recovering::new(owner, mark).map(Box::new))
                    .transpose()?;
                self.on.greeting.greet(recovering);
                self.given = held.iter().map(|g| GrantId(g.0)).collect();
                self.hold_ms = HOLD_MS;
                if matches!(events.first(), Some(Event::Failed)) {
                    return self.forgot(owner, host, upto.0, base);
                }
                // One the server no longer lists is not owed to it.
                self.releasing
                    .retain(|n| held.contains(&wire::GrantId(n.0)));
                for event in events {
                    self.event(owner, host, event)?;
                }
                Ok(())
            }
        }
    }

    /// The server is behind what it had made durable: what it was lent and
    /// what was saved there may be gone, and the programs are told.
    fn forgot(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        said: u64,
        base: Position,
    ) -> io::Result<()> {
        log(format_args!(
            "owner link: the server is at position {said}, short of {} that it had saved: lost",
            base.0
        ));
        owner.rolled_back();
        self.event(owner, host, Event::Failed)
    }

    /// Keep the handles the server gave of what was made here.
    fn made<const MAX: usize>(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        known: &List<wire::Known<'_>, MAX>,
    ) -> io::Result<()> {
        if known.is_empty() {
            return Ok(());
        }
        let mut made = Vec::with_capacity(known.len());
        for known in known.iter() {
            made.push((known.id, handle_of(known.handle.0)?));
        }
        owner.handles(&made, |old, new| host.rehandled(old, new))
    }

    fn applied(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        applied: &Applied<'_>,
        create: Option<Position>,
    ) -> io::Result<()> {
        self.made(owner, host, &applied.made)?;
        let upto = Position(applied.upto.seq.0);
        if let Some(create) = create
            && never_named(create, upto, !applied.made.is_empty())
        {
            owner.unnamed(create);
        }
        probe::at(probe::Point::Applied, 0);
        self.event(owner, host, Event::Position { upto })
    }

    fn page_adopted(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        number: GrantId,
        results: &[u8],
        now: Millis,
    ) -> io::Result<()> {
        let Some(adopting) = self.on.adopting.as_mut().filter(|a| a.number == number) else {
            return Ok(());
        };
        match answer::<Adopted>(results)? {
            Answer::Done(page) => {
                host.adopted(number, &page)?;
                let opens = adopting.opens.len().min(ADOPTS);
                // Locks went only with the last opens.
                if adopting.opens.len() <= ADOPTS {
                    let locks = adopting.locks.len().min(ADOPTS);
                    adopting.locks.drain(..locks);
                }
                adopting.opens.drain(..opens);
                adopting.out = false;
                if adopting.opens.is_empty() && adopting.locks.is_empty() {
                    self.on.adopting = None;
                    self.event(owner, host, Event::Adopted { number })?;
                }
                Ok(())
            }
            Answer::Failed { .. } => self.event(owner, host, Event::Failed),
            Answer::Refused(status) => {
                self.on.adopting = None;
                self.on.put_off = Some(number);
                if status == STALE {
                    self.event(owner, host, Event::Stale { number })?;
                }
                self.refused("ADOPT", status, now);
                Ok(())
            }
        }
    }

    /// What SYNC answered: what is kept for each grant, and how far the log
    /// is durable.
    fn synced(&mut self, owner: &Owner, host: &dyn Host, synced: &Synced) -> io::Result<()> {
        let kept = synced.kept.iter().map(|kept| {
            let left = Disk {
                blocks: kept.blocks,
                inodes: kept.inodes,
            };
            (GrantId(kept.grant.0), left)
        });
        let kept: Vec<_> = kept.collect();
        let applied = Position(synced.applied.0);
        for event in synced_events(&kept, applied, Position(synced.at.seq.0)) {
            self.event(owner, host, event)?;
        }
        Ok(())
    }

    fn granted(
        &mut self,
        owner: &Owner,
        host: &dyn Host,
        folder: Handle,
        granted: Granted,
        sent: Millis,
        generation: u64,
    ) -> io::Result<()> {
        let room = Room {
            opens: granted.room.opens,
            locks: granted.room.locks,
            blocks: granted.room.blocks,
            inodes: granted.room.inodes,
        };
        let number = GrantId(granted.grant.0);
        // One that covers nothing here would be held for nothing, and the
        // folder asked for refused as this holder's own: it is as one recalled
        // that is not held, and goes back at once.
        let Some(node) = host.lent(folder, &granted.node) else {
            log(format_args!(
                "lent: grant {} is of no folder here",
                number.0
            ));
            return self.event(owner, host, Event::Recalled { number });
        };
        self.given.insert(number);
        let event = Event::Granted {
            number,
            node,
            upto: Position(granted.applied.seq.0),
            sent,
            generation,
            room,
            ids: granted.ids,
            times: Times {
                oldest: granted.oldest.cast_signed(),
                newest: granted.newest.cast_signed(),
            },
            keeps: granted.keeps,
        };
        self.event(owner, host, event)?;
        // Said once it is held: a run shows by it that it worked from a lent
        // folder, and may count on the grant from then on.
        log(format_args!("lent: grant {}", number.0));
        Ok(())
    }
}
