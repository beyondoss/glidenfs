//! The event loop: one `epoll` set for every connection and listener of every
//! volume, the threads that serve it, and one timer thread.
//!
//! One idle thread waits on the set ([`idle`]). A thread that wakes takes one
//! thing, hands the wait to another and, before it works, sees that one is
//! idle: threads are made on demand, at most [`MAX_THREADS`], and all but one
//! leave when not needed. A connection holds no thread. Sockets are armed
//! one-shot; whatever else wants a connection looked at (a callback, room in
//! its budget, a deadline, a stop) puts its name in a queue the same threads
//! serve.
mod idle;

use super::{
    conn::{CarriedConn, Conn, Member},
    served::Volume,
    stream::socket::Socket,
};
use crate::rpc::after;
use crate::{
    export::Export,
    limits::{MAX_THREADS, PARKED_QUIET, RESERVED_THREADS, WORKER_QUIET},
    report::{die, report},
    sync::{Rank, Ranked, lock_io},
};
use glidenfs_kernels::admission::Principal;
use rustix::event::{
    EventfdFlags, Timespec,
    epoll::{self, EventData, EventFlags},
    eventfd,
};
use rustix::io::Errno;
use std::{
    any::Any,
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, VecDeque},
    io,
    mem::MaybeUninit,
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// What the loop's threads are called: tools tell them by it.
pub(crate) const WORKER_NAME: &str = "nfs-worker";
/// The token of the queue's eventfd, and of the one that ends every thread.
const QUEUE: u64 = 0;
const QUIT: u64 = 1;
/// The first token of a connection or listener.
const FIRST_TOKEN: u64 = 2;
/// How long a listener short of descriptors waits before it accepts again.
const ACCEPT_AGAIN: Duration = Duration::from_millis(100);
/// How often a pause looks whether what was running has ended.
const STILL_LOOK: Duration = Duration::from_micros(200);
/// How often leases are looked at.
const TICK: Duration = Duration::from_secs(1);
/// A volume with no connection has its leases looked at every this many ticks.
const QUIET_TICKS: u64 = 16;

/// What the loop calls for each connection a listener accepts.
pub(crate) type Accept = Box<dyn FnMut(TcpStream, SocketAddr) + Send>;

struct Acceptor {
    listener: TcpListener,
    /// `None` once the listener is closing.
    accept: Ranked<Option<Accept>>,
}

#[derive(Clone)]
enum Entry {
    Conn(Arc<Conn>),
    Listener(Arc<Acceptor>),
}

enum Ready {
    Token(u64),
    Tick(Arc<Volume>),
}

#[derive(Default)]
struct Timers {
    due: BinaryHeap<Reverse<(Instant, u64)>>,
}

pub(crate) struct Loop {
    epoll: OwnedFd,
    queue: Ranked<VecDeque<Ready>>,
    /// Counts what is in `queue`: each read takes one.
    queued: OwnedFd,
    quit_now: OwnedFd,
    quit: AtomicBool,
    entries: Ranked<HashMap<u64, Entry>>,
    tokens: AtomicU64,
    /// Threads in, or on their way to, the wait.
    waiting: AtomicUsize,
    /// Which of those waits on the set, and the others.
    idle: idle::Idle,
    live: Ranked<usize>,
    ended: Condvar,
    timers: Ranked<Timers>,
    timers_changed: Condvar,
    timer: Ranked<Option<JoinHandle<()>>>,
    volumes: Ranked<Vec<Weak<Volume>>>,
    /// Requests in flight, over all volumes.
    requests: AtomicUsize,
    /// Stopped at record boundaries: nothing is taken (`server/takeover`).
    paused: AtomicBool,
    /// Threads that are taking something now.
    taking: AtomicUsize,
}

impl Loop {
    /// One for a process.
    pub(crate) fn new() -> io::Result<Arc<Self>> {
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        let queued = eventfd(
            0,
            EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK | EventfdFlags::SEMAPHORE,
        )?;
        let quit_now = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        // Level-triggered: the queue wakes while it holds anything, and the
        // end wakes every thread.
        epoll::add(&epoll, &queued, EventData::new_u64(QUEUE), EventFlags::IN)?;
        epoll::add(&epoll, &quit_now, EventData::new_u64(QUIT), EventFlags::IN)?;
        let this = Arc::new(Self {
            epoll,
            queue: Ranked::vital(Rank::Shared, VecDeque::new()),
            queued,
            quit_now,
            quit: AtomicBool::new(false),
            entries: Ranked::vital(Rank::Shared, HashMap::new()),
            tokens: AtomicU64::new(FIRST_TOKEN),
            waiting: AtomicUsize::new(0),
            idle: idle::Idle::new(),
            live: Ranked::vital(Rank::Shared, 0),
            ended: Condvar::new(),
            timers: Ranked::vital(Rank::Shared, Timers::default()),
            timers_changed: Condvar::new(),
            timer: Ranked::vital(Rank::Shared, None),
            volumes: Ranked::vital(Rank::Shared, Vec::new()),
            requests: AtomicUsize::new(0),
            paused: AtomicBool::new(false),
            taking: AtomicUsize::new(0),
        });
        let timer = Arc::clone(&this);
        let timer = thread::Builder::new()
            .name(WORKER_NAME.into())
            .spawn(move || crate::report::vital("timer", || timer.keep_time()))?;
        *lock_io(&this.timer)? = Some(timer);
        this.staff();
        Ok(this)
    }

    /// Serve `export`'s connections. `fenced` runs once if a request of the
    /// volume panicked.
    pub(crate) fn serve(
        self: &Arc<Self>,
        export: Arc<Export>,
        fenced: Box<dyn Fn() + Send + Sync>,
    ) -> Served {
        let volume = Volume::new(Arc::clone(self), export, fenced);
        if let Ok(mut volumes) = lock_io(&self.volumes) {
            volumes.retain(|v| v.strong_count() != 0);
            volumes.push(Arc::downgrade(&volume));
        }
        Served(volume)
    }

    /// Accept from `listener` on the loop's threads, one call of `accept` at a
    /// time, until the returned value drops.
    pub(crate) fn listen(
        self: &Arc<Self>,
        listener: TcpListener,
        accept: Accept,
    ) -> io::Result<Listening> {
        listener.set_nonblocking(true)?;
        let token = self.token();
        let acceptor = Arc::new(Acceptor {
            listener,
            accept: Ranked::new(Rank::Accept, Some(accept)),
        });
        lock_io(&self.entries)?.insert(token, Entry::Listener(Arc::clone(&acceptor)));
        let listening = Listening {
            event_loop: Arc::clone(self),
            token,
            acceptor,
        };
        epoll::add(
            &self.epoll,
            &listening.acceptor.listener,
            EventData::new_u64(token),
            EventFlags::IN | EventFlags::ONESHOT,
        )?;
        self.staff();
        Ok(listening)
    }

    /// Take nothing more: what is woken from now is dropped, and
    /// [`Loop::resume`] looks at everything again. What runs goes on.
    pub(crate) fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    /// Whether nothing is being taken, within `limit` of [`Loop::pause`]: no
    /// request runs and every connection is between records.
    pub(crate) fn still_within(&self, limit: Duration) -> bool {
        let by = after(Instant::now(), limit);
        loop {
            if self.taking.load(Ordering::SeqCst) == 0 {
                return true;
            }
            if Instant::now() >= by {
                return false;
            }
            thread::sleep(STILL_LOOK);
        }
    }

    pub(super) fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Take everything again. A dropped wakeup left its socket disarmed, so
    /// every connection and listener is looked at.
    pub(crate) fn resume(self: &Arc<Self>) {
        self.paused.store(false, Ordering::SeqCst);
        let tokens: Vec<u64> = lock_io(&self.entries)
            .map_or_else(|_| Vec::new(), |entries| entries.keys().copied().collect());
        for token in tokens {
            self.wake(token);
        }
        self.staff();
    }

    /// End every thread once it has finished what it took, waiting at most
    /// `limit`. Close the volumes first: what is still open is dropped as it
    /// is, unless a thread is still at work on it.
    pub(crate) fn shutdown(&self, limit: Duration) {
        self.quit.store(true, Ordering::Release);
        // Fails only on a full counter, which already wakes.
        rustix::io::write(&self.quit_now, &1u64.to_ne_bytes()).ok();
        if let Ok(timers) = lock_io(&self.timers) {
            self.timers_changed.notify_all();
            drop(timers);
        }
        if let Ok(mut timer) = lock_io(&self.timer)
            && let Some(timer) = timer.take()
        {
            crate::report::joined("timer", timer.join()).ok();
        }
        let by = after(Instant::now(), limit);
        let mut held = lock_io(&self.live).ok();
        while let Some(live) = held.take().filter(|live| **live != 0) {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() {
                report(format_args!("event loop: {} threads did not end", *live));
                return;
            }
            held = live
                .wait_timeout(&self.ended, left.min(TICK))
                .map(|woken| woken.0);
        }
        if let Ok(mut entries) = lock_io(&self.entries) {
            let dropped = std::mem::take(&mut *entries);
            drop(entries);
            drop(dropped);
        }
        if let Ok(mut queue) = lock_io(&self.queue) {
            queue.clear();
        }
    }

    fn token(&self) -> u64 {
        self.tokens.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn full(&self) -> bool {
        self.requests.load(Ordering::Relaxed) >= MAX_THREADS - RESERVED_THREADS
    }

    /// Whether requests hold so many threads that each volume starts few.
    pub(super) fn short(&self) -> bool {
        let taken = self.requests.load(Ordering::Relaxed);
        glidenfs_kernels::inflight::short(taken, MAX_THREADS - RESERVED_THREADS)
    }

    pub(super) fn took(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn returned(&self) {
        self.requests.fetch_sub(1, Ordering::Relaxed);
    }

    /// Have a thread look at `token`.
    pub(super) fn wake(&self, token: u64) {
        self.enqueue(Ready::Token(token));
    }

    fn enqueue(&self, ready: Ready) {
        let Ok(mut queue) = lock_io(&self.queue) else {
            return;
        };
        queue.push_back(ready);
        drop(queue);
        while rustix::io::write(&self.queued, &1u64.to_ne_bytes()) == Err(Errno::INTR) {}
    }

    pub(super) fn arm(
        &self,
        socket: BorrowedFd<'_>,
        token: u64,
        events: EventFlags,
    ) -> io::Result<()> {
        Ok(epoll::modify(
            &self.epoll,
            socket,
            EventData::new_u64(token),
            events | EventFlags::ONESHOT,
        )?)
    }

    /// The connection `token` is over.
    pub(super) fn forget(&self, socket: BorrowedFd<'_>, token: u64) {
        // Fails only for a socket that is already gone.
        epoll::delete(&self.epoll, socket).ok();
        if let Ok(mut entries) = lock_io(&self.entries) {
            let entry = entries.remove(&token);
            drop(entries);
            drop(entry);
        }
    }

    /// Wake `token` at `by`.
    pub(super) fn at(&self, by: Instant, token: u64) {
        let Ok(mut timers) = lock_io(&self.timers) else {
            return;
        };
        let sooner = timers.due.peek().is_none_or(|Reverse((at, _))| by < *at);
        timers.due.push(Reverse((by, token)));
        if sooner {
            self.timers_changed.notify_one();
        }
    }

    fn keep_time(&self) {
        let mut tick = after(Instant::now(), TICK);
        let mut ticks = 0u64;
        while !self.quit.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= tick {
                tick = after(now, TICK);
                ticks = ticks.wrapping_add(1);
                self.tick(ticks.is_multiple_of(QUIET_TICKS));
            }
            let Ok(mut timers) = lock_io(&self.timers) else {
                return;
            };
            let mut due = Vec::new();
            while let Some(Reverse((at, token))) = timers.due.peek().copied()
                && at <= now
            {
                timers.due.pop();
                due.push(token);
            }
            let next = timers.due.peek().map_or(tick, |Reverse((at, _))| *at);
            if due.is_empty() && !self.quit.load(Ordering::Acquire) {
                let wait = next.min(tick).saturating_duration_since(Instant::now());
                if timers.wait_timeout(&self.timers_changed, wait).is_none() {
                    die(&"the timer's lock was held through a panic");
                }
            } else {
                drop(timers);
            }
            for token in due {
                self.wake(token);
            }
        }
    }

    fn tick(&self, all: bool) {
        let volumes: Vec<_> = lock_io(&self.volumes).map_or_else(
            |_| Vec::new(),
            |volumes| volumes.iter().filter_map(Weak::upgrade).collect(),
        );
        for volume in volumes {
            // One tick of a volume at a time: a stuck disk holds one thread.
            if !volume.closing()
                && (all || volume.connections() != 0)
                && !volume.ticking.swap(true, Ordering::AcqRel)
            {
                self.enqueue(Ready::Tick(volume));
            }
        }
    }

    /// Make a thread if none waits.
    fn staff(self: &Arc<Self>) {
        if self.waiting.load(Ordering::Acquire) != 0 || self.quit.load(Ordering::Acquire) {
            return;
        }
        {
            let Ok(mut live) = lock_io(&self.live) else {
                return;
            };
            if *live >= MAX_THREADS {
                return;
            }
            *live = live.saturating_add(1);
        }
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let this = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name(WORKER_NAME.into())
            .spawn(move || crate::report::vital("worker", || this.work()));
        if let Err(e) = spawned {
            report(format_args!("worker thread: {e}"));
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            self.left();
        }
    }

    fn left(&self) {
        if let Ok(mut live) = lock_io(&self.live) {
            *live = live.saturating_sub(1);
            self.ended.notify_all();
        }
    }

    /// Whether an idle thread may leave: all but the last do. One step, so
    /// that two which give up together leave one.
    fn spare(&self) -> bool {
        self.waiting
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n > 1).then(|| n.saturating_sub(1))
            })
            .is_ok()
    }

    /// A thread's life: it is counted in `waiting` here.
    fn work(self: Arc<Self>) {
        let quiet = Timespec::try_from(WORKER_QUIET).ok();
        while !self.quit.load(Ordering::Acquire) {
            if !self.idle.lead(PARKED_QUIET, || self.spare()) {
                return self.left();
            }
            let mut events = [MaybeUninit::<epoll::Event>::uninit(); 1];
            let waited = epoll::wait(&self.epoll, &mut events, quiet.as_ref())
                .map(|(got, _)| got.first().map(|e| (e.data.u64(), e.flags)));
            self.idle.pass();
            let event = match waited {
                Ok(event) => event,
                Err(Errno::INTR) => continue,
                Err(e) => {
                    report(format_args!("event loop: {e}"));
                    break;
                }
            };
            let Some((token, flags)) = event else {
                if self.spare() {
                    return self.left();
                }
                continue;
            };
            let ready = match token {
                QUIT => break,
                QUEUE => match self.dequeue() {
                    Some(ready) => ready,
                    None => continue,
                },
                token => Ready::Token(token),
            };
            let writable = token != QUEUE && flags.contains(EventFlags::OUT);
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            self.staff();
            // Counted before the pause is read: whoever pauses and then
            // finds none taking has nothing running behind it.
            self.taking.fetch_add(1, Ordering::SeqCst);
            if self.paused() {
                if let Ready::Tick(volume) = ready {
                    volume.ticked();
                }
            } else if catch_unwind(AssertUnwindSafe(|| self.take(ready, writable))).is_err() {
                report(format_args!("event loop: a panic outside any request"));
            }
            self.taking.fetch_sub(1, Ordering::SeqCst);
            self.waiting.fetch_add(1, Ordering::AcqRel);
        }
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        self.left();
    }

    fn dequeue(&self) -> Option<Ready> {
        // Another thread may have taken the count first.
        rustix::io::read(&self.queued, &mut [0; 8]).ok()?;
        self.queue.lock_or_die().pop_front()
    }

    fn take(self: &Arc<Self>, ready: Ready, writable: bool) {
        match ready {
            Ready::Token(token) => {
                let entry = lock_io(&self.entries)
                    .ok()
                    .and_then(|entries| entries.get(&token).cloned());
                match entry {
                    Some(Entry::Conn(conn)) => conn.woken(writable),
                    Some(Entry::Listener(acceptor)) => self.accept(token, &acceptor),
                    None => {}
                }
            }
            Ready::Tick(volume) => {
                volume.export.fence.run("tick", || tick(&volume.export));
                volume.ticked();
            }
        }
    }

    fn accept(&self, token: u64, acceptor: &Acceptor) {
        let Ok(mut accept) = lock_io(&acceptor.accept) else {
            return;
        };
        let Some(accept) = accept.as_mut() else {
            return;
        };
        loop {
            match acceptor.listener.accept() {
                Ok((stream, peer)) => accept(stream, peer),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) => {}
                // The machine is short of something: not at once again.
                Err(e) => {
                    report(format_args!("accept: {e}"));
                    return self.at(after(Instant::now(), ACCEPT_AGAIN), token);
                }
            }
        }
        let events = EventFlags::IN | EventFlags::ONESHOT;
        if let Err(e) = epoll::modify(
            &self.epoll,
            &acceptor.listener,
            EventData::new_u64(token),
            events,
        ) {
            report(format_args!("listener: cannot arm: {e}"));
            self.at(after(Instant::now(), ACCEPT_AGAIN), token);
        }
    }

    /// Threads that exist now, the timer aside.
    #[cfg(test)]
    pub(crate) fn threads(&self) -> usize {
        lock_io(&self.live).map_or(0, |live| *live)
    }
}

/// Once a second, drop expired leases.
fn tick(export: &Export) {
    export.core.tick_if_due();
    if let Some(owners) = &export.owners {
        owners.tick(export);
    }
}

/// A listener on the loop. Dropping it closes the listener, after a call of
/// its `accept` that is running returns: the port is free when the drop is.
pub(crate) struct Listening {
    event_loop: Arc<Loop>,
    token: u64,
    acceptor: Arc<Acceptor>,
}

impl Drop for Listening {
    fn drop(&mut self) {
        let listener = self.acceptor.listener.as_fd();
        self.event_loop.forget(listener, self.token);
        if let Ok(mut accept) = lock_io(&self.acceptor.accept) {
            accept.take();
        }
        // A thread that had taken the entry holds the socket a moment longer.
        while Arc::strong_count(&self.acceptor) > 1 {
            std::thread::yield_now();
        }
    }
}

/// One volume on the loop.
#[derive(Clone)]
pub(crate) struct Served(pub(super) Arc<Volume>);

impl Served {
    /// Serve a connection. `socket` is made and configured; `held` is dropped
    /// after it, once the connection has ended.
    pub(crate) fn add(
        &self,
        socket: Arc<Socket>,
        principal: Option<Arc<Principal>>,
        held: Box<dyn Any + Send + Sync>,
    ) -> io::Result<()> {
        self.join(socket, principal, held, false, None)
    }

    /// Answer a refused peer's calls with why, until it closes or the deadline
    /// of a peer that never authenticated passes.
    pub(crate) fn deny(
        &self,
        socket: Arc<Socket>,
        held: Box<dyn Any + Send + Sync>,
    ) -> io::Result<()> {
        self.join(socket, None, held, true, None)
    }

    /// Serve a connection another instance served, from where it left it.
    /// The loop is paused: nothing of it is read before [`Loop::resume`].
    pub(crate) fn adopt(
        &self,
        socket: Arc<Socket>,
        held: Box<dyn Any + Send + Sync>,
        carried: CarriedConn,
    ) -> io::Result<()> {
        self.join(socket, None, held, false, Some(carried))
    }

    /// The connections of this volume, as a successor takes them up. The loop
    /// is paused and still. A connection that is ending, and one that only is
    /// told why it is refused, is not among them.
    pub(crate) fn carry(&self) -> io::Result<Vec<(Arc<Socket>, CarriedConn)>> {
        let entries: Vec<Entry> = lock_io(&self.0.event_loop.entries)?
            .values()
            .cloned()
            .collect();
        let mut carried = Vec::new();
        for entry in entries {
            if let Entry::Conn(conn) = entry
                && conn.of(&self.0)
                && let Some(state) = conn.carry()?
            {
                carried.push((conn.shared_socket(), state));
            }
        }
        Ok(carried)
    }

    fn join(
        &self,
        socket: Arc<Socket>,
        principal: Option<Arc<Principal>>,
        held: Box<dyn Any + Send + Sync>,
        denied: bool,
        carried: Option<CarriedConn>,
    ) -> io::Result<()> {
        let volume = &self.0;
        let event_loop = &volume.event_loop;
        let token = event_loop.token();
        // Asked before anything is taken: a connection reported as failed is
        // not left served, with no deadline.
        let due = socket.preauth_left()?.or(socket.timeouts().0);
        if !volume.join(token, Arc::clone(&socket)) {
            return Err(io::Error::other("the volume is closing"));
        }
        let member = Member {
            volume: Arc::clone(volume),
            token,
            held: Some(held),
        };
        let mut conn = Conn::new(member, socket, denied)?;
        if let Some(conn) = Arc::get_mut(&mut conn) {
            conn.attach(principal);
            if let Some(carried) = carried {
                conn.restore(carried)?;
            }
        }
        lock_io(&event_loop.entries)?.insert(token, Entry::Conn(Arc::clone(&conn)));
        let added = epoll::add(
            &event_loop.epoll,
            conn.socket().descriptor(),
            EventData::new_u64(token),
            EventFlags::IN | EventFlags::RDHUP | EventFlags::ONESHOT,
        );
        if let Err(e) = added {
            event_loop.forget(conn.socket().descriptor(), token);
            return Err(e.into());
        }
        // Its pre-authentication deadline, or idle timeout, starts now.
        if let Some(due) = due {
            event_loop.at(after(Instant::now(), due), token);
        }
        event_loop.staff();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_caps(&self, caps: glidenfs_kernels::inflight::Caps) {
        self.0.set_caps(caps);
    }

    #[cfg(test)]
    pub(crate) fn event_loop(&self) -> Arc<Loop> {
        Arc::clone(&self.0.event_loop)
    }

    /// Requests in flight.
    #[cfg(test)]
    pub(crate) fn busy(&self) -> usize {
        self.0.requests()
    }

    /// Threads of the loop that serves this volume.
    #[cfg(test)]
    pub(crate) fn live(&self) -> usize {
        self.0.event_loop.threads()
    }

    #[cfg(test)]
    pub(crate) fn before_rearm(&self, hook: Box<dyn FnMut() + Send>) {
        if let Ok(mut armed) = self.0.probe.before_arm.lock() {
            *armed = Some(hook);
        }
    }

    /// The server's stop flag alone, with no socket shut.
    #[cfg(test)]
    pub(crate) fn stop(&self) {
        self.0.flag();
    }

    /// How the first connection to end did, once one has.
    #[cfg(test)]
    pub(crate) fn ended(&self) -> Option<Result<(), io::ErrorKind>> {
        lock_io(&self.0.probe.ended).ok()?.first().copied()
    }

    /// Run `work` for the volume: a panic in it fences the volume.
    pub(crate) fn fenced(&self, name: &'static str, work: impl FnOnce()) {
        self.0.export.fence.run(name, work);
    }

    /// Connections added and not yet ended.
    pub(crate) fn connections(&self) -> usize {
        self.0.connections()
    }

    /// Take no more connections and stop reading the ones there are.
    pub(crate) fn close(&self) {
        self.0.close();
    }

    /// Whether, within `limit` of [`Served::close`], every request finished,
    /// its reply left and every connection is gone.
    pub(crate) fn closed_within(&self, limit: Duration) -> bool {
        self.0.closed_within(limit)
    }
}
