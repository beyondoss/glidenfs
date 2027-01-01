//! The serving of one mount on the process's threads: first what a dead one
//! held, then what the kernel sends. One thread at a time reads the device,
//! and hands the reading on before it runs what it read
//! ([`glidenfs_kernels::client_pool`]).
use super::{
    Config, Device, Filesystem, opcode,
    request::{Request, Shared, Spare},
    slots::{self, Slot},
};
use crate::{
    log,
    pool::{self, End, Pool},
    sync::lock,
};
use glidenfs_kernels::client_pool;
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};
use std::{
    collections::HashSet,
    io,
    os::fd::AsFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

/// A request that was in flight this often when its server died is taken to
/// be what kills them.
const MOST_TRIES: u8 = 3;
/// Between tries at a buffer to read into.
const NO_BUFFER: Duration = Duration::from_millis(100);
/// How long a buffer goes unused before its memory is given back.
const COOL: Duration = Duration::from_secs(1);

/// Serve the mount until it is unmounted. Returns at the first error, a panic
/// included: the caller ends that mount.
pub fn serve(device: &Device, config: Config, filesystem: Arc<impl Filesystem>) -> io::Result<()> {
    let (over, told) = mpsc::channel();
    let end = End::new(move |why| {
        // Heard by the one below, which waits for nothing else.
        let _ = over.send(why);
    });
    start(device, config, filesystem, &end)?;
    told.recv().map_err(io::Error::other)?
}

/// [`serve`] without a thread to wait on it: `end` hears how it went.
pub(crate) fn start(
    device: &Device,
    config: Config,
    filesystem: Arc<impl Filesystem>,
    end: &Arc<End>,
) -> io::Result<()> {
    let pool = pool::pool()?;
    let memory = slots::map(&device.memory, config)?;
    let shared = Arc::new(Shared {
        device: device.fuse.try_clone()?,
        slots: Arc::new(memory.slots),
        parked: Arc::new(memory.parked),
        spare: Mutex::new(Spare::new(memory.spare)),
        room: Mutex::default(),
        readers: config.slots,
    });
    // Whoever reads was told there is something, and is not to wait if there
    // is not.
    let flags = fcntl_getfl(&shared.device)?;
    fcntl_setfl(&shared.device, flags | OFlags::NONBLOCK)?;
    filesystem.serving(super::Calls::of(&shared));
    let server = Server { shared, filesystem };
    server.recover(memory.held, memory.waited);
    let service = Arc::new(Service {
        server,
        ceiling: config.slots,
        busy: Mutex::new(0),
        watch: OnceLock::new(),
        stopped: AtomicBool::new(false),
        sweeping: AtomicBool::new(false),
        end: Arc::clone(end),
        pool,
    });
    let ready = Arc::clone(&service);
    let device = &service.server.shared.device;
    let watch = pool.watch(device, Arc::new(move || ready.ready()))?;
    // Set here only, and before the first event.
    let _ = service.watch.set(watch);
    pool.arm(device, watch)
}

/// One mount as the threads serve it.
struct Service<F> {
    server: Server<F>,
    /// The most of its requests that run at once.
    ceiling: usize,
    /// How many do.
    busy: Mutex<usize>,
    watch: OnceLock<u64>,
    stopped: AtomicBool,
    /// A sweep of the buffers is to come.
    sweeping: AtomicBool,
    end: Arc<End>,
    pool: &'static Pool,
}

impl<F: Filesystem> Service<F> {
    /// The device can be read, and this thread alone was told.
    fn ready(self: &Arc<Self>) {
        let served = catch_unwind(AssertUnwindSafe(|| self.one()));
        let served = served.unwrap_or_else(|_| Err(io::Error::other("a FUSE reader panicked")));
        if let Err(e) = served {
            self.stop(Err(e));
        }
    }

    /// Read one request and run it.
    fn one(self: &Arc<Self>) -> io::Result<()> {
        let shared = &self.server.shared;
        let mut slot = match shared.slots.take() {
            Ok(Some(slot)) => slot,
            Ok(None) => {
                self.arm_later();
                return Ok(());
            }
            Err(e) => {
                log(format_args!(
                    "no memory to read a request with, reading waits: {e}"
                ));
                self.arm_later();
                return Ok(());
            }
        };
        self.sweep_later();
        match slot.read(shared.device.as_fd()) {
            Ok(()) => {
                if let Some(header) = slot.header() {
                    // Before the next is read, here or elsewhere.
                    self.server.filesystem.taken(header);
                }
                self.gate(client_pool::taken)?;
                self.server.dispatch(slot, false);
                self.gate(client_pool::done)
            }
            // It was interrupted before it could be read, or there is none.
            Err(Errno::NOENT | Errno::INTR | Errno::AGAIN) => {
                slot.free();
                self.arm()
            }
            // Unmounted.
            Err(Errno::NODEV) => {
                slot.free();
                self.stop(Ok(()));
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    fn gate(&self, step: fn(usize, usize) -> (usize, bool)) -> io::Result<()> {
        let arm = {
            let mut busy = lock(&self.busy);
            let (now, arm) = step(*busy, self.ceiling);
            *busy = now;
            arm
        };
        if arm { self.arm() } else { Ok(()) }
    }

    fn arm(&self) -> io::Result<()> {
        let stopped = || self.stopped.load(Ordering::Acquire);
        match self.watch.get() {
            Some(&watch) if !stopped() => {
                let armed = self.pool.arm(&self.server.shared.device, watch);
                // Stopped meanwhile: it is not watched, rightly.
                if stopped() { Ok(()) } else { armed }
            }
            _ => Ok(()),
        }
    }

    fn arm_later(self: &Arc<Self>) {
        let service = Arc::clone(self);
        self.pool.after(NO_BUFFER, move || {
            if let Err(e) = service.arm() {
                service.stop(Err(e));
            }
        });
    }

    fn stop(&self, why: io::Result<()>) {
        if let Some(&watch) = self.watch.get()
            && !self.stopped.swap(true, Ordering::AcqRel)
        {
            self.pool.unwatch(&self.server.shared.device, watch);
        }
        self.end.raise(why);
    }

    fn sweep_later(self: &Arc<Self>) {
        if self.sweeping.load(Ordering::SeqCst) || self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let service = Arc::downgrade(self);
        self.pool.after(COOL, move || {
            if let Some(service) = service.upgrade() {
                service.sweep();
            }
        });
    }

    fn sweep(self: &Arc<Self>) {
        self.sweeping.store(false, Ordering::SeqCst);
        let shared = &self.server.shared;
        let warm = shared.slots.sweep() | lock(&shared.spare).sweep();
        // A running request's buffer comes back warm.
        if warm || *lock(&self.busy) > 0 {
            self.sweep_later();
        }
    }
}

/// Whether a request of `opcode` gives the program something it holds on to:
/// an open, or a lock. One answered for a killed program is still taken up by a
/// successor, to get it from the server and give it back.
pub(super) fn grants(opcode: u32) -> bool {
    matches!(
        opcode,
        opcode::OPEN | opcode::CREATE | opcode::SETLK | opcode::SETLKW
    )
}

struct Server<F> {
    shared: Arc<Shared>,
    filesystem: Arc<F>,
}

impl<F: Filesystem> Server<F> {
    /// Hand over what a dead server held, oldest first: the order the kernel
    /// sent them.
    fn recover(&self, held: Vec<Slot>, waited: Vec<Slot>) {
        let unique = |s: &Slot| s.header().map_or(0, |h| h.unique);
        let parked: HashSet<u64> = waited.iter().map(unique).collect();
        let mut all: Vec<_> = waited
            .into_iter()
            .map(|s| s.returning_to(&self.shared.parked))
            .collect();
        for slot in held {
            let slot = slot.returning_to(&self.shared.slots);
            // A server died between parking a request and freeing its slot.
            if parked.contains(&unique(&slot)) {
                slot.free();
            } else {
                all.push(slot);
            }
        }
        all.sort_by_key(unique);
        for slot in all {
            // Answered, and nothing it asks can leave anything behind.
            if let Some(header) = slot.header()
                && slot.notes().answered.load(Ordering::Relaxed) != 0
                && !grants(header.opcode)
            {
                slot.free();
                self.filesystem.refused(header);
                continue;
            }
            let tries = slot.notes().tries.fetch_add(1, Ordering::Relaxed) + 1;
            if tries >= MOST_TRIES
                && let Some(header) = slot.header()
            {
                log(format_args!(
                    "request {} (opcode {}) was in flight at {MOST_TRIES} deaths; answering EIO",
                    header.unique, header.opcode
                ));
                if slot.notes().answered.load(Ordering::Relaxed) == 0 {
                    self.shared.answer_unread(slot, Errno::IO);
                    self.filesystem.gave_up(header);
                } else {
                    slot.free();
                    self.filesystem.refused(header);
                }
                continue;
            }
            if let Some(header) = slot.header() {
                self.filesystem.taken(header);
            }
            self.dispatch(slot, true);
        }
    }

    fn dispatch(&self, slot: Slot, recovered: bool) {
        let Some(header) = slot.header() else {
            return slot.free();
        };
        if header.opcode == opcode::INTERRUPT {
            return self.interrupt(slot);
        }
        let request = Request::new(slot, Arc::clone(&self.shared), header, recovered);
        self.filesystem.handle(request);
    }

    /// INTERRUPT is the transport's: it ends a wait. One that overtook its
    /// request is sent again by the kernel, which is what EAGAIN asks.
    fn interrupt(&self, slot: Slot) {
        let target = slot.body().first_chunk().map(|b| u64::from_ne_bytes(*b));
        if target.is_some_and(|t| self.shared.interrupt(t)) {
            return slot.free();
        }
        self.shared.answer_unread(slot, Errno::AGAIN);
    }
}
