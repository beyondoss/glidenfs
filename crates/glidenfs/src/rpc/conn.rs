//! One connection, from whichever thread the event loop woke for it.
//!
//! Its reading side is one owned value ([`State`]): the thread that takes it
//! is the only one that reads, authenticates and admits, so those stay in the
//! order the requests arrive. It reads what has arrived and no more (a record
//! still in part stays here), and before a request that may wait for the disk
//! runs, puts the value back and arms the socket, so that the next record
//! wakes another thread. Nothing here waits for the peer: a deadline is the
//! loop's timer, a full socket is `EPOLLOUT`, and a wakeup is a place in the
//! loop's queue.
use super::{
    Dispatched, IDLE, Job, Role, Serving,
    dispatch::dispatch,
    lend::{closed, push_to_owners},
    record::{Assembler, Step},
    served::Volume,
    stream::{self, ReplyStream, Room, socket::Socket},
};
use crate::rpc::after;
use crate::{
    buffers::Buffer,
    limits::RECORD_DEADLINE,
    report::report,
    session::CarriedBindings,
    sync::{Rank, Ranked, lock_io},
};
use glidenfs_kernels::admission::Principal;
use rustix::event::epoll::EventFlags;
use std::{
    any::Any,
    cell::RefCell,
    io,
    ops::ControlFlow,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    time::{Duration, Instant},
};

/// What a connection reads into before the bytes are a record's. Small enough
/// to keep a few; a fragment at least this large is read straight in place.
const INBOX: usize = 8192;
/// How long until a connection short of buffers that others hold looks again.
const LOOK_AGAIN: Duration = Duration::from_millis(10);

thread_local! {
    /// A thread's spare inbox: a connection holds one only while bytes it has
    /// read wait for it.
    static SPARE: RefCell<Option<Box<[u8; INBOX]>>> = const { RefCell::new(None) };
}

struct Inbox {
    bytes: Box<[u8; INBOX]>,
    at: usize,
    end: usize,
}

impl Inbox {
    fn new() -> Self {
        let spare = SPARE.with(|spare| spare.try_borrow_mut().ok().and_then(|mut s| s.take()));
        Self {
            bytes: spare.unwrap_or_else(|| Box::new([0; INBOX])),
            at: 0,
            end: 0,
        }
    }

    fn unread(&self) -> &[u8] {
        self.bytes.get(self.at..self.end).unwrap_or_default()
    }

    fn give_back(self) {
        SPARE.with(|spare| {
            if let Ok(mut spare) = spare.try_borrow_mut() {
                *spare = Some(self.bytes);
            }
        });
    }
}

/// A record that has arrived in part.
struct Partial {
    record: Buffer,
    assembler: Assembler,
    /// When all of it must have arrived.
    by: Instant,
    /// It waits for a large buffer: the wait is the server's own.
    wants_large: bool,
}

/// What a read of the connection came to.
enum Read {
    Record(Buffer),
    /// Nothing more has arrived.
    Pending,
    NoBuffer,
}

/// The reading side of a connection.
pub(super) struct State {
    role: Role,
    inbox: Option<Inbox>,
    partial: Option<Partial>,
    /// A whole record its volume has no slot for yet.
    held: Option<Buffer>,
    /// When bytes last arrived: what the idle timeout counts from.
    heard: Instant,
    /// Why the connection is ending; it goes once nothing of it runs.
    ending: Option<io::Result<()>>,
    /// The earliest the timer has been asked to wake it.
    timer: Option<Instant>,
}

struct Slot {
    /// `None` while a thread has it, and for good once the connection ended.
    state: Option<Box<State>>,
    /// Something came for the connection while its state was taken.
    woken: bool,
    writable: bool,
}

/// The place a connection holds in its volume. Dropped after the connection's
/// socket. The volume forgets it before the caller's permits return: the other
/// order leaves a free permit beside a connection still counted, and a client
/// there is room for is refused.
pub(super) struct Member {
    pub(super) volume: Arc<Volume>,
    pub(super) token: u64,
    pub(super) held: Option<Box<dyn Any + Send + Sync>>,
}

impl Drop for Member {
    fn drop(&mut self) {
        self.volume.left(self.token);
        drop(self.held.take());
    }
}

pub(super) struct Conn {
    slot: Ranked<Slot>,
    replies: Arc<ReplyStream<Arc<Socket>>>,
    socket: Arc<Socket>,
    member: Member,
}

/// A record that had arrived in part.
#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedPartial {
    bytes: Vec<u8>,
    assembler: Assembler,
    wants_large: bool,
}

/// One connection between two records, as the next instance takes it up.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedConn {
    /// The attested peer.
    peer: Option<u32>,
    bindings: CarriedBindings,
    /// Read from the socket and not yet part of a record.
    unread: Vec<u8>,
    partial: Option<CarriedPartial>,
    held: Option<Vec<u8>>,
    replies: stream::CarriedStream,
}

impl CarriedConn {
    pub(crate) fn peer(&self) -> Option<Principal> {
        self.peer.map(Principal::Peer)
    }
}

/// What the loop does with a connection after its turn.
enum Next {
    /// Wake it for more requests (`read`), and by `by` at the latest.
    Arm {
        read: bool,
        by: Option<Instant>,
    },
    Run(Box<Job<Arc<Socket>>>),
    End,
}

impl Conn {
    pub(super) fn new(member: Member, socket: Arc<Socket>, denied: bool) -> io::Result<Arc<Self>> {
        let replies = Arc::new(ReplyStream::new(Arc::clone(&socket)));
        let volume = &member.volume;
        let token = member.token;
        let mut role = Role::new(denied);
        let event_loop = Arc::downgrade(&volume.event_loop);
        replies.wake().on_notify(move || {
            if let Some(event_loop) = event_loop.upgrade() {
                event_loop.wake(token);
            }
        });
        role.bindings.back.share_wake(replies.wake());
        push_to_owners(
            &mut role.bindings,
            &volume.export,
            &replies,
            &volume.buffers,
        );
        let state = State {
            role,
            inbox: None,
            partial: None,
            held: None,
            heard: Instant::now(),
            ending: None,
            timer: None,
        };
        Ok(Arc::new(Self {
            slot: Ranked::new(
                Rank::Leaf,
                Slot {
                    state: Some(Box::new(state)),
                    woken: false,
                    writable: false,
                },
            ),
            replies,
            socket,
            member,
        }))
    }

    pub(super) fn attach(&mut self, principal: Option<Arc<Principal>>) {
        if let Ok(mut slot) = self.slot.lock()
            && let Some(state) = slot.state.as_mut()
        {
            state.role.principal = principal;
        }
    }

    pub(super) fn socket(&self) -> &Socket {
        &self.socket
    }

    pub(super) fn shared_socket(&self) -> Arc<Socket> {
        Arc::clone(&self.socket)
    }

    pub(super) fn of(&self, volume: &Arc<Volume>) -> bool {
        Arc::ptr_eq(&self.member.volume, volume)
    }

    /// `None` for one a successor does not take: ending, or refused.
    pub(super) fn carry(&self) -> io::Result<Option<CarriedConn>> {
        let replies = self.replies.carry()?;
        let slot = lock_io(&self.slot)?;
        let Some(state) = slot.state.as_ref() else {
            return Err(io::Error::other("a connection is not at rest"));
        };
        if state.ending.is_some() || state.role.denied || self.replies.failure().is_err() {
            return Ok(None);
        }
        let peer = state.role.principal.as_deref().map(|p| match *p {
            Principal::Peer(address) => address,
        });
        Ok(Some(CarriedConn {
            peer,
            bindings: state.role.bindings.carry(),
            unread: state
                .inbox
                .as_ref()
                .map(|i| i.unread().to_vec())
                .unwrap_or_default(),
            partial: state.partial.as_ref().map(|p| CarriedPartial {
                bytes: p.record.0.clone(),
                assembler: p.assembler,
                wants_large: p.wants_large,
            }),
            held: state.held.as_ref().map(|r| r.0.clone()),
            replies,
        }))
    }

    /// Put back what [`Conn::carry`] took, before the connection is armed.
    pub(super) fn restore(&mut self, carried: CarriedConn) -> io::Result<()> {
        let CarriedConn {
            peer,
            mut bindings,
            unread,
            partial,
            held,
            replies,
        } = carried;
        let buffers = Arc::clone(&self.member.volume.buffers);
        let export = Arc::clone(&self.member.volume.export);
        self.replies.restore(replies, &buffers)?;
        let share = Arc::clone(self.replies.share());
        // A record keeps the size of buffer it had.
        let buffer = |bytes: &[u8], large: bool| -> io::Result<Buffer> {
            let mut record = buffers.take();
            if (large || bytes.len() > crate::limits::SMALL_RECORD) && !record.enlarge(&share) {
                return Err(io::Error::other("no large buffer for a carried record"));
            }
            record.0.clear();
            record.0.extend_from_slice(bytes);
            Ok(record)
        };
        let none = || io::Error::other("a new connection has no state");
        // Nothing reads the connection yet: its callback paths are out of it
        // while they are taken up.
        let held_links = lock_io(&self.slot)?
            .state
            .as_mut()
            .map(|state| std::mem::take(&mut state.role.bindings.back));
        let mut links = held_links.ok_or_else(none)?;
        bindings.take_links(&mut links, &export)?;
        let mut slot = lock_io(&self.slot)?;
        let state = slot.state.as_mut().ok_or_else(none)?;
        state.role.principal = peer.map(|a| Arc::new(Principal::Peer(a)));
        state.role.bindings.restore(bindings, links);
        if !unread.is_empty() {
            let mut inbox = Inbox::new();
            let to = inbox.bytes.get_mut(..unread.len());
            let to = to.ok_or_else(|| io::Error::other("more unread than an inbox holds"))?;
            #[allow(clippy::disallowed_methods, reason = "both are that long")]
            to.copy_from_slice(&unread);
            inbox.end = unread.len();
            state.inbox = Some(inbox);
        }
        state.partial = partial
            .map(|p| -> io::Result<Partial> {
                Ok(Partial {
                    record: buffer(&p.bytes, p.assembler.wants_large_buffer(p.bytes.len()))?,
                    assembler: p.assembler,
                    by: after(Instant::now(), RECORD_DEADLINE),
                    wants_large: p.wants_large,
                })
            })
            .transpose()?;
        state.held = held.map(|bytes| buffer(&bytes, false)).transpose()?;
        let bindings = &state.role.bindings;
        let owned = (bindings.named(), bindings.pusher.clone());
        drop(slot);
        if let (Some(owners), (Some(conn), Some(pusher))) = (&export.owners, owned) {
            owners.returned(conn.0, &pusher)?;
        }
        Ok(())
    }

    /// The connection was woken: by its socket (`writable`: it has room), or
    /// by the loop's queue.
    pub(super) fn woken(&self, writable: bool) {
        // Each request runs in its volume's fence. A panic in the rest of a
        // turn loses the connection's state: the volume is fenced, and the
        // connection goes rather than stay with no one to read it.
        if catch_unwind(AssertUnwindSafe(|| self.turns(writable))).is_err() {
            let fence = &self.member.volume.export.fence;
            fence.trip(&"a connection's turn panicked");
            self.drop_socket();
        }
    }

    /// End a connection whose State cannot be had: nothing else would ever
    /// read it again.
    fn drop_socket(&self) {
        self.replies.close();
        self.member
            .volume
            .event_loop
            .forget(self.socket.descriptor(), self.member.token);
    }

    fn turns(&self, writable: bool) {
        let Some((mut state, mut writable)) = self.take(writable) else {
            return;
        };
        loop {
            let was_ending = state.ending.is_some();
            let fence = &self.member.volume.export.fence;
            let next = match fence.run("turn", || self.turn(&mut state, writable)) {
                Some(Ok(next)) => next,
                Some(Err(e)) => {
                    self.end(&mut state, Err(e));
                    // One that cannot even end its work goes as it is.
                    if was_ending {
                        return self.finish(state);
                    }
                    writable = false;
                    continue;
                }
                // Fenced: nothing more of the volume is answered.
                None => {
                    self.end(&mut state, Ok(()));
                    return self.finish(state);
                }
            };
            match next {
                Next::Arm { read, by } => {
                    self.schedule(&mut state, by);
                    let Some(back) = self.put_back(state, read, false) else {
                        return;
                    };
                    (state, writable) = back;
                }
                Next::Run(job) => {
                    // Given up first: this thread may stay in the request
                    // as long as its disk likes, and the next record, or a
                    // stalled send, is another's.
                    let stall = self.replies.expiry(self.socket.timeouts().1);
                    let by = [stall.ok().flatten(), self.idle_by(&state)];
                    self.schedule(&mut state, by.into_iter().flatten().min());
                    self.put_back(state, true, true);
                    return job.run(&self.member.volume.export);
                }
                Next::End => return self.finish(state),
            }
        }
    }

    fn take(&self, writable: bool) -> Option<(Box<State>, bool)> {
        let Ok(mut slot) = lock_io(&self.slot) else {
            self.drop_socket();
            return None;
        };
        let state = slot.state.take();
        if state.is_some() {
            // What was left for whoever came next.
            slot.woken = false;
        }
        if state.is_none() {
            slot.woken = true;
            slot.writable |= writable;
        }
        let writable = state.is_some() && std::mem::take(&mut slot.writable) || writable;
        state.map(|state| (state, writable))
    }

    /// Put the state back and arm the socket, under one lock: whoever is woken
    /// next finds it, and arms after. The state comes back if something came
    /// for the connection meanwhile, unless this thread has a request to run
    /// (`runs`): then the queue hands that on too.
    fn put_back(&self, state: Box<State>, read: bool, runs: bool) -> Option<(Box<State>, bool)> {
        // Before the slot, which ranks under the outbox. A send that stalls
        // after this wakes the connection, which the slot then notes.
        let stalled = self.replies.stalled();
        let Ok(mut slot) = lock_io(&self.slot) else {
            self.finish(state);
            return None;
        };
        let woken = std::mem::take(&mut slot.woken);
        if woken && !runs {
            return Some((state, std::mem::take(&mut slot.writable)));
        }
        let buffered = read && state.inbox.is_some();
        let mut events = EventFlags::empty();
        events.set(EventFlags::IN | EventFlags::RDHUP, read);
        events.set(EventFlags::OUT, stalled);
        slot.state = Some(state);
        #[cfg(test)]
        if let Ok(mut hook) = self.member.volume.probe.before_arm.lock()
            && let Some(hook) = hook.as_mut()
        {
            hook();
        }
        // With nothing to wait for it stays disarmed: a hung-up socket would
        // otherwise wake a thread for ever.
        if !events.is_empty()
            && let Err(e) = self.member.volume.event_loop.arm(
                self.socket.descriptor(),
                self.member.token,
                events,
            )
        {
            report(format_args!("connection: cannot arm: {e}"));
            self.socket.stop_reading();
            self.member.volume.event_loop.wake(self.member.token);
        }
        // The socket says nothing of bytes already read: the queue does, for
        // the next thread, whether or not the socket has room.
        if buffered || woken {
            self.member.volume.event_loop.wake(self.member.token);
        }
        None
    }

    fn schedule(&self, state: &mut State, by: Option<Instant>) {
        let Some(by) = by else {
            return;
        };
        // One place in the timer's queue serves until a sooner one is needed.
        if state.timer.is_none_or(|at| by < at || at <= Instant::now()) {
            state.timer = Some(by);
            self.member.volume.event_loop.at(by, self.member.token);
        }
    }

    /// When the idle timeout, or the pre-authentication deadline, is next due.
    fn idle_by(&self, state: &State) -> Option<Instant> {
        let idle = self.socket.timeouts().0.map(|idle| {
            let due = after(state.heard, idle);
            // One with requests running is looked at again, not ended.
            due.max(after(Instant::now(), Duration::from_secs(1)))
        });
        let preauth = self.socket.preauth_left().ok().flatten();
        let preauth = preauth.map(|left| after(Instant::now(), left));
        [idle, preauth, state.partial.as_ref().map(|p| p.by)]
            .into_iter()
            .flatten()
            .min()
    }

    fn end(&self, state: &mut State, why: io::Result<()>) {
        state.held = None;
        state.partial = None;
        if let Some(inbox) = state.inbox.take() {
            inbox.give_back();
        }
        if why.is_err() || state.ending.is_none() {
            state.ending = Some(why);
        }
    }

    /// What has run out of time.
    fn expired(&self, state: &State) -> io::Result<()> {
        self.socket.preauth_left()?;
        self.replies.expire(self.socket.timeouts().1)?;
        if let Some(partial) = &state.partial
            && !partial.wants_large
            && Instant::now() >= partial.by
        {
            return Err(io::Error::new(io::ErrorKind::TimedOut, stream::Late));
        }
        if let Some(idle) = self.socket.timeouts().0
            && state.heard.elapsed() >= idle
            && state.held.is_none()
            && self.replies.running()? == 0
        {
            // Bytes waiting unread are not silence.
            if self.socket.arrived() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    stream::Idle(idle),
                ));
            }
        }
        Ok(())
    }

    fn turn(&self, state: &mut State, writable: bool) -> io::Result<Next> {
        let volume = &self.member.volume;
        if writable {
            self.replies.resume()?;
        }
        if state.ending.is_none() {
            if volume.closing() {
                self.end(state, Ok(()));
            } else {
                self.replies.failure()?;
                self.expired(state)?;
            }
        }
        let serving = Serving {
            export: &volume.export,
            replies: &self.replies,
            buffers: &volume.buffers,
            volume: Some((volume, self.member.token)),
        };
        if state.ending.is_none() {
            let back = &mut state.role;
            back.bindings
                .back
                .flush(&mut back.callback, &mut serving.records())?;
        }
        loop {
            if state.ending.is_some() {
                // What was admitted still finishes and is sent.
                if self.replies.drained()? {
                    return Ok(Next::End);
                }
                self.replies.expire(self.socket.timeouts().1).ok();
                let by = self.replies.expiry(self.socket.timeouts().1)?;
                return Ok(Next::Arm { read: false, by });
            }
            if volume.closing() {
                self.end(state, Ok(()));
                continue;
            }
            // A record boundary: a successor takes it from here.
            if volume.event_loop.paused() {
                return self.wait(state, false);
            }
            let record = match self.next_record(state)? {
                ControlFlow::Continue(record) => record,
                ControlFlow::Break(next) => return Ok(next),
            };
            let quiet = || -> io::Result<bool> {
                Ok(state.inbox.is_none()
                    && self.socket.arrived() == 0
                    && self.replies.running()? == 0)
            };
            match dispatch(&serving, &mut state.role, record, quiet)? {
                Dispatched::Done => {
                    self.replies.failure()?;
                    // Nothing buffered: arming looks at the socket itself, and
                    // costs no read that finds nothing.
                    if state.inbox.is_none() && !state.role.bindings.back.pending() {
                        return self.wait(state, true);
                    }
                    let back = &mut state.role;
                    back.bindings
                        .back
                        .flush(&mut back.callback, &mut serving.records())?;
                }
                Dispatched::Held(record) => {
                    state.held = Some(record);
                    return self.wait(state, false);
                }
                Dispatched::Run(job) => return Ok(Next::Run(job)),
            }
        }
    }

    /// The record to dispatch next, or what the connection does until there
    /// is one.
    fn next_record(&self, state: &mut State) -> io::Result<ControlFlow<Next, Buffer>> {
        if let Some(record) = state.held.take() {
            return Ok(ControlFlow::Continue(record));
        }
        match self.replies.room(&self.member.volume.buffers)? {
            Room::Free => {}
            Room::Full => return self.wait(state, false).map(ControlFlow::Break),
            Room::Starved => return self.retry().map(ControlFlow::Break),
        }
        Ok(match self.read(state)? {
            Read::Record(record) => ControlFlow::Continue(record),
            Read::Pending => ControlFlow::Break(self.wait(state, true)?),
            Read::NoBuffer => ControlFlow::Break(self.retry()?),
        })
    }

    fn wait(&self, state: &mut State, read: bool) -> io::Result<Next> {
        let stall = self.replies.expiry(self.socket.timeouts().1)?;
        let by = [stall, self.idle_by(state)].into_iter().flatten().min();
        Ok(Next::Arm { read, by })
    }

    /// Other connections return buffers without waking this one.
    fn retry(&self) -> io::Result<Next> {
        Ok(Next::Arm {
            read: false,
            by: Some(after(Instant::now(), LOOK_AGAIN)),
        })
    }

    /// The next record, from what has arrived.
    fn read(&self, state: &mut State) -> io::Result<Read> {
        loop {
            let partial = match &mut state.partial {
                Some(partial) => partial,
                None => {
                    // A buffer is taken only for a record that is arriving.
                    if state.inbox.is_none() && !self.receive(&mut state.inbox, &mut state.heard)? {
                        return Ok(Read::Pending);
                    }
                    let unauthenticated = self.socket.preauth_left()?.is_some();
                    let mut record = self.member.volume.buffers.take();
                    record.0.clear();
                    state.partial.insert(Partial {
                        record,
                        assembler: Assembler::new(unauthenticated),
                        by: after(Instant::now(), RECORD_DEADLINE),
                        wants_large: false,
                    })
                }
            };
            let step = if partial.wants_large {
                Step::Large
            } else {
                let space = partial.assembler.space(&mut partial.record);
                let n = if let Some(inbox) = &mut state.inbox {
                    let unread = inbox.unread();
                    let n = unread.len().min(space.len());
                    if let (Some(to), Some(from)) = (space.get_mut(..n), unread.get(..n)) {
                        #[allow(clippy::disallowed_methods, reason = "both are n long")]
                        to.copy_from_slice(from);
                    }
                    inbox.at = inbox.at.saturating_add(n);
                    if inbox.unread().is_empty()
                        && let Some(inbox) = state.inbox.take()
                    {
                        inbox.give_back();
                    }
                    n
                } else if space.len() >= INBOX {
                    match received(self.socket.read_now(space))? {
                        Some(n) => {
                            state.heard = Instant::now();
                            n
                        }
                        None => return Ok(Read::Pending),
                    }
                } else if self.receive(&mut state.inbox, &mut state.heard)? {
                    continue;
                } else {
                    return Ok(Read::Pending);
                };
                partial.assembler.filled(n, &mut partial.record)?
            };
            let step = match step {
                Step::Large if partial.record.enlarge(self.replies.share()) => {
                    partial.wants_large = false;
                    partial.by = after(Instant::now(), RECORD_DEADLINE);
                    partial.assembler.fit(&mut partial.record)?
                }
                Step::Large => {
                    partial.wants_large = true;
                    return Ok(Read::NoBuffer);
                }
                step => step,
            };
            if step == Step::Done
                && let Some(partial) = state.partial.take()
            {
                return Ok(Read::Record(partial.record));
            }
        }
    }

    /// Fill an inbox from the socket; `false` if nothing has arrived.
    fn receive(&self, inbox: &mut Option<Inbox>, heard: &mut Instant) -> io::Result<bool> {
        let mut fresh = Inbox::new();
        match received(self.socket.read_now(fresh.bytes.as_mut_slice())) {
            Ok(Some(n)) => {
                fresh.end = n;
                *heard = Instant::now();
                *inbox = Some(fresh);
                Ok(true)
            }
            Ok(None) => {
                fresh.give_back();
                Ok(false)
            }
            Err(e) => {
                fresh.give_back();
                Err(e)
            }
        }
    }

    /// Whatever ended the reading, what was admitted has finished and been
    /// sent: now the connection's bindings drop.
    fn finish(&self, mut state: Box<State>) {
        let volume = &self.member.volume;
        if let Some(named) = state.role.bindings.named() {
            // A fenced volume is dropped whole, with nothing told to it.
            volume
                .export
                .fence
                .run("close", || closed(&volume.export, named));
        }
        // End the old transport before dropping its bindings can requeue
        // an unacknowledged callback onto a surviving connection.
        self.replies.close();
        // A send that failed is why the connection ended, whatever the reading
        // saw after the shutdown.
        let why = state.ending.take().unwrap_or(Ok(()));
        let ended = self.replies.failure().and(why);
        #[cfg(test)]
        if let Ok(mut said) = volume.probe.ended.lock() {
            said.push(ended.as_ref().copied().map_err(io::Error::kind));
        }
        said(ended);
        volume
            .event_loop
            .forget(self.socket.descriptor(), self.member.token);
    }
}

/// `None`: nothing has arrived. An end of stream is an error.
fn received(read: io::Result<usize>) -> io::Result<Option<usize>> {
    match read {
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(n) => Ok(Some(n)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Report why a connection ended, unless its peer just closed it.
fn said(ended: io::Result<()>) {
    let Err(e) = ended else {
        return;
    };
    if e.kind() == io::ErrorKind::UnexpectedEof {
        return;
    }
    if e.get_ref()
        .is_some_and(|why| why.is::<stream::Idle>() || why.is::<stream::Late>())
    {
        report(format_args!("{e}"));
    } else {
        report(format_args!("connection: {e}"));
    }
}

/// The idle timeout a connection of this server is configured with.
pub(crate) fn configure(socket: &Socket) -> io::Result<()> {
    socket.configure(IDLE)
}
