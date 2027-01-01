//! One set of threads and one event set for every mount of the process. A
//! thread waits for any of: a descriptor that is ready, a job, a time. What it
//! then does may block: the last one to take work makes another first
//! ([`glidenfs_kernels::client_pool`]), and one left with nothing ends.
use crate::{log, sync::lock};
use glidenfs_kernels::client_pool;
use rustix::{
    buffer::spare_capacity,
    event::{EventfdFlags, epoll, eventfd},
    io::Errno,
    time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec},
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    os::fd::{AsFd, OwnedFd},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// How long a thread past the spare ones waits for work before it ends.
const LINGER: Timespec = Timespec {
    tv_sec: 10,
    tv_nsec: 0,
};

/// The event data of the job bell and of the timer; descriptors come after.
const BELL: u64 = 0;
const TIMER: u64 = 1;

type Job = Box<dyn FnOnce() + Send>;
type Ready = Arc<dyn Fn() + Send + Sync>;

/// A time asked for, to take it back by.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Alarm(Instant, u64);

/// The threads and what they wait on.
pub(crate) struct Pool {
    events: OwnedFd,
    /// Counts the queued jobs, one read each.
    bell: OwnedFd,
    jobs: Mutex<VecDeque<Job>>,
    timer: OwnedFd,
    alarms: Mutex<BTreeMap<Alarm, Job>>,
    watched: Mutex<HashMap<u64, Ready>>,
    next: AtomicU64,
    /// Threads waiting for work.
    idle: AtomicUsize,
}

/// The process's own, made at first use.
pub(crate) fn pool() -> io::Result<&'static Pool> {
    static POOL: OnceLock<Pool> = OnceLock::new();
    static STARTED: Mutex<bool> = Mutex::new(false);
    let mut started = lock(&STARTED);
    if let (true, Some(pool)) = (*started, POOL.get()) {
        return Ok(pool);
    }
    let pool = match POOL.get() {
        Some(pool) => pool,
        None => {
            let made = Pool::new()?;
            POOL.get_or_init(|| made)
        }
    };
    for _ in 0..client_pool::SPARE {
        pool.add_thread()?;
    }
    *started = true;
    Ok(pool)
}

impl Pool {
    fn new() -> io::Result<Self> {
        let events = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        let flags = EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK | EventfdFlags::SEMAPHORE;
        let bell = eventfd(0, flags)?;
        let timer = rustix::time::timerfd_create(
            TimerfdClockId::Monotonic,
            TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
        )?;
        let data = epoll::EventData::new_u64;
        epoll::add(&events, &bell, data(BELL), epoll::EventFlags::IN)?;
        let edge = epoll::EventFlags::IN | epoll::EventFlags::ET;
        epoll::add(&events, &timer, data(TIMER), edge)?;
        Ok(Self {
            events,
            bell,
            jobs: Mutex::default(),
            timer,
            alarms: Mutex::default(),
            watched: Mutex::default(),
            next: AtomicU64::new(TIMER + 1),
            idle: AtomicUsize::new(0),
        })
    }

    fn add_thread(&'static self) -> io::Result<()> {
        self.idle.fetch_add(1, Ordering::SeqCst);
        let made = thread::Builder::new().spawn(move || self.work());
        if let Err(e) = made {
            self.idle.fetch_sub(1, Ordering::SeqCst);
            return Err(e);
        }
        Ok(())
    }

    fn work(&'static self) {
        let mut events = Vec::with_capacity(1);
        loop {
            let linger = client_pool::retires(self.idle.load(Ordering::SeqCst));
            events.clear();
            let waited = epoll::wait(
                &self.events,
                spare_capacity(&mut events),
                linger.then_some(&LINGER),
            );
            match waited {
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => {
                    log(format_args!("pool_thread_lost_total: {e}"));
                    self.idle.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
            }
            let Some(data) = events.first().map(|event| event.data.u64()) else {
                let ends = self
                    .idle
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |idle| {
                        client_pool::retires(idle).then(|| idle - 1)
                    });
                if linger && ends.is_ok() {
                    return;
                }
                continue;
            };
            let idle = self.idle.fetch_sub(1, Ordering::SeqCst) - 1;
            if client_pool::grows(idle)
                && let Err(e) = self.add_thread()
            {
                // What is queued waits for a thread to come back.
                log(format_args!("pool_thread_refused_total: {e}"));
            }
            // What a job or a source does is its own to catch and end; this
            // keeps the thread and its count if one did not.
            if catch_unwind(AssertUnwindSafe(|| self.handle(data))).is_err() {
                log(format_args!("pool_panic_total: a job panicked"));
            }
            self.idle.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn handle(&self, data: u64) {
        match data {
            BELL => {
                let mut one = [0; 8];
                if rustix::io::read(&self.bell, &mut one).is_ok() {
                    let job = lock(&self.jobs).pop_front();
                    if let Some(job) = job {
                        job();
                    }
                }
            }
            TIMER => self.ring(),
            id => {
                let ready = lock(&self.watched).get(&id).map(Arc::clone);
                if let Some(ready) = ready {
                    ready();
                }
            }
        }
    }

    /// Run `job` on a thread.
    pub(crate) fn run(&self, job: impl FnOnce() + Send + 'static) {
        lock(&self.jobs).push_back(Box::new(job));
        if let Err(e) = rustix::io::write(&self.bell, &1_u64.to_ne_bytes()) {
            log(format_args!("a job is not heard of: {e}"));
        }
    }

    /// Run `job` after `pause`, unless it is taken back first.
    pub(crate) fn after(&self, pause: Duration, job: impl FnOnce() + Send + 'static) -> Alarm {
        let at = Instant::now() + pause;
        let alarm = Alarm(at, self.next.fetch_add(1, Ordering::Relaxed));
        let mut alarms = lock(&self.alarms);
        let soonest = alarms.keys().next().is_none_or(|first| alarm < *first);
        alarms.insert(alarm, Box::new(job));
        if soonest {
            self.set_timer(pause);
        }
        alarm
    }

    pub(crate) fn cancel(&self, alarm: Alarm) {
        lock(&self.alarms).remove(&alarm);
    }

    fn set_timer(&self, pause: Duration) {
        // Zero would disarm it.
        let pause = pause.max(Duration::from_nanos(1));
        let spec = Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec: i64::try_from(pause.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: pause.subsec_nanos().into(),
            },
        };
        let set = rustix::time::timerfd_settime(&self.timer, TimerfdTimerFlags::empty(), &spec);
        if let Err(e) = set {
            log(format_args!("the timer is not set: {e}"));
        }
    }

    /// Queue every job whose time has come.
    fn ring(&self) {
        let mut expirations = [0; 8];
        // Only to clear it: what is due is in the list.
        let _ = rustix::io::read(&self.timer, &mut expirations);
        let due: Vec<Job> = {
            let mut alarms = lock(&self.alarms);
            let now = Instant::now();
            let later = alarms.split_off(&Alarm(now, u64::MAX));
            let due = std::mem::replace(&mut *alarms, later);
            if let Some(Alarm(at, _)) = alarms.keys().next() {
                self.set_timer(at.saturating_duration_since(now));
            }
            due.into_values().collect()
        };
        for job in due {
            self.run(job);
        }
    }

    /// Have `ready` run once when `fd` can be read, each time [`Pool::arm`]
    /// asks. Not armed yet.
    pub(crate) fn watch(&self, fd: impl AsFd, ready: Ready) -> io::Result<u64> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        lock(&self.watched).insert(id, ready);
        let data = epoll::EventData::new_u64(id);
        if let Err(e) = epoll::add(&self.events, fd, data, epoll::EventFlags::ONESHOT) {
            lock(&self.watched).remove(&id);
            return Err(e.into());
        }
        Ok(id)
    }

    pub(crate) fn arm(&self, fd: impl AsFd, id: u64) -> io::Result<()> {
        let data = epoll::EventData::new_u64(id);
        let wanted = epoll::EventFlags::IN | epoll::EventFlags::ONESHOT;
        Ok(epoll::modify(&self.events, fd, data, wanted)?)
    }

    /// Before `fd` is closed.
    pub(crate) fn unwatch(&self, fd: impl AsFd, id: u64) {
        if let Err(e) = epoll::delete(&self.events, fd) {
            log(format_args!("a descriptor stays watched: {e}"));
        }
        let ready = lock(&self.watched).remove(&id);
        drop(ready);
    }
}

/// Why something that threads serve is over, said once.
pub(crate) struct End(Mutex<Option<Over>>);

type Over = Box<dyn FnOnce(io::Result<()>) + Send>;

impl End {
    pub(crate) fn new(over: impl FnOnce(io::Result<()>) + Send + 'static) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some(Box::new(over)))))
    }

    /// The first says why; the rest say nothing.
    pub(crate) fn raise(&self, why: io::Result<()>) {
        let over = lock(&self.0).take();
        if let Some(over) = over {
            over(why);
        }
    }
}

thread_local! {
    /// The lane this thread's job has a place in, if the job may give it up.
    static PLACE: Cell<Option<Arc<Lane>>> = const { Cell::new(None) };
}

/// The job this thread runs is to wait long: give up its place in its lane, so
/// that it holds up no other job there. Nothing elsewhere.
pub(crate) fn waits_in_place() {
    if let Some(lane) = PLACE.take() {
        lane.give_up_a_place();
    }
}

/// Jobs of one mount, at most `limit` at once. One that panics ends the mount.
pub(crate) struct Lane {
    limit: usize,
    /// Its jobs are each their own: one that waits long gives up its place.
    gives_up: bool,
    state: Mutex<(usize, VecDeque<Job>)>,
    end: Arc<End>,
    pool: &'static Pool,
}

impl Lane {
    pub(crate) fn new(limit: usize, end: &Arc<End>) -> io::Result<Arc<Self>> {
        Self::made(limit, false, end)
    }

    /// [`Lane::new`] for jobs that wait for no other of the lane, any of which
    /// may leave it by [`waits_in_place`].
    pub(crate) fn of_waits(limit: usize, end: &Arc<End>) -> io::Result<Arc<Self>> {
        Self::made(limit, true, end)
    }

    fn made(limit: usize, gives_up: bool, end: &Arc<End>) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            limit,
            gives_up,
            state: Mutex::default(),
            end: Arc::clone(end),
            pool: pool()?,
        }))
    }

    pub(crate) fn run(self: &Arc<Self>, job: impl FnOnce() + Send + 'static) {
        let mut state = lock(&self.state);
        state.1.push_back(Box::new(job));
        if state.0 < self.limit {
            state.0 += 1;
            drop(state);
            let lane = Arc::clone(self);
            self.pool.run(move || lane.drain());
        }
    }

    /// The place of a job that goes on without it: to the next one queued, if
    /// any is.
    fn give_up_a_place(self: &Arc<Self>) {
        let mut state = lock(&self.state);
        if state.1.is_empty() {
            state.0 -= 1;
        } else {
            drop(state);
            let lane = Arc::clone(self);
            self.pool.run(move || lane.drain());
        }
    }

    fn drain(self: &Arc<Self>) {
        loop {
            let job = {
                let mut state = lock(&self.state);
                let Some(job) = state.1.pop_front() else {
                    state.0 -= 1;
                    return;
                };
                job
            };
            PLACE.set(self.gives_up.then(|| Arc::clone(self)));
            if catch_unwind(AssertUnwindSafe(job)).is_err() {
                self.end
                    .raise(Err(io::Error::other("a job of the mount panicked")));
            }
            // Given up: the place is another's, or nobody's.
            if self.gives_up && PLACE.take().is_none() {
                return;
            }
        }
    }
}
