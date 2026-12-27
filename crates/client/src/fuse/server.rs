//! The loop of a serving process: first what a dead one held, then what the
//! kernel sends.
use super::{
    Config, Device, Filesystem, abi, opcode,
    request::{Intake, Request, Shared},
    slots::{self, Pool, Slot},
};
use crate::log;
use rustix::{
    buffer::spare_capacity,
    event::epoll,
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};
use std::{
    collections::HashSet,
    io,
    os::fd::AsFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, atomic::Ordering, mpsc},
    thread,
};

/// A request that was in flight this often when its server died is taken to
/// be what kills them.
const MOST_TRIES: u8 = 3;

/// Tell the supervisor this server has come up, before it asks anything of
/// another: the start limit is on our own process alone.
pub fn up(device: &Device) -> io::Result<()> {
    slots::serving(&device.memory)
}

/// Serve the mount until it is unmounted. Returns at the first error of any
/// reader, a panic included: the caller ends the process, and its successor is
/// the recovery.
pub fn serve(device: Device, config: Config, filesystem: Arc<impl Filesystem>) -> io::Result<()> {
    let memory = slots::map(&device.memory, config)?;
    slots::serving(&device.memory)?;
    let (waited, unused): (Vec<_>, Vec<_>) = memory
        .parked
        .into_iter()
        .partition(|s| s.header().is_some());
    let shared = Arc::new(Shared {
        device: device.fuse.try_clone()?,
        slots: Arc::new(Pool::new(memory.free, memory.reserve, memory.held.len())),
        parked: Arc::new(Pool::fixed(unused)),
        spare: Mutex::new(memory.spare),
        room: Mutex::default(),
        intakes: (0..config.slots).map(|_| Intake::default()).collect(),
    });
    // A reader waits in `epoll`, never in `read`: its `Intake` is odd over the
    // read, and nobody may be waited for who waits for a request.
    let flags = fcntl_getfl(&shared.device)?;
    fcntl_setfl(&shared.device, flags | OFlags::NONBLOCK)?;
    let server = Arc::new(Server { shared, filesystem });
    server.recover(memory.held, waited);
    let (ended, first) = mpsc::channel();
    for reader in 0..config.slots {
        let (server, ended) = (Arc::clone(&server), ended.clone());
        thread::Builder::new().spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| server.read(reader)));
            let result = result.unwrap_or_else(|_| Err(io::Error::other("a FUSE reader panicked")));
            // Nobody listens after the first, which is all that matters.
            let _ = ended.send(result);
        })?;
    }
    first.recv().map_err(io::Error::other)?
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
            let tries = slot.notes().tries.fetch_add(1, Ordering::Relaxed) + 1;
            if tries >= MOST_TRIES
                && let Some(header) = slot.header()
            {
                log(format_args!(
                    "request {} (opcode {}) was in flight at {MOST_TRIES} deaths; answering EIO",
                    header.unique, header.opcode
                ));
                let failed = abi::error_of(Errno::IO);
                self.shared.answer(slot, failed, &[]);
                self.filesystem.refused(header);
                continue;
            }
            if let Some(header) = slot.header() {
                self.filesystem.taken(header);
            }
            self.dispatch(slot, true);
        }
    }

    fn read(&self, reader: usize) -> io::Result<()> {
        let intake = self.shared.intakes.get(reader);
        let intake = intake.ok_or_else(|| io::Error::other("a FUSE reader has no intake"))?;
        // One for each reader, so that a request wakes one of them.
        let ready = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        let wanted = epoll::EventFlags::IN | epoll::EventFlags::EXCLUSIVE;
        let data = epoll::EventData::new_u64(0);
        epoll::add(&ready, &self.shared.device, data, wanted)?;
        let mut events = Vec::with_capacity(1);
        loop {
            let mut slot = self.shared.slots.take();
            events.clear();
            match epoll::wait(&ready, spare_capacity(&mut events), None) {
                Ok(_) => {}
                Err(Errno::INTR) => {
                    slot.free();
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
            intake.begin();
            let read = slot.read(self.shared.device.as_fd());
            if read.is_ok()
                && let Some(header) = slot.header()
            {
                self.filesystem.taken(header);
            }
            intake.end();
            match read {
                Ok(()) => self.dispatch(slot, false),
                // Another reader had it, or it was interrupted before it
                // could be read.
                Err(Errno::NOENT | Errno::INTR | Errno::AGAIN) => slot.free(),
                // Unmounted.
                Err(Errno::NODEV) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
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
        let again = abi::error_of(Errno::AGAIN);
        self.shared.answer(slot, again, &[]);
    }
}
