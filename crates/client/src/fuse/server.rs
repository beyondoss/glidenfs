//! The loop of a serving process: first what a dead one held, then what the
//! kernel sends.
use super::{
    Config, Device, Filesystem, abi, opcode,
    request::{Request, Shared},
    slots::{self, Pool, Slot},
};
use rustix::io::Errno;
use std::{
    collections::HashSet,
    io,
    os::fd::AsFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, atomic::Ordering, mpsc},
    thread,
};

/// A request that was in flight this often when its server died is taken to
/// be what kills them (design-client.md section 11).
const MOST_TRIES: u8 = 3;

/// Serve the mount until it is unmounted. Returns at the first error of any
/// reader, a panic included: the caller ends the process, and its successor is
/// the recovery.
pub fn serve(device: Device, config: Config, filesystem: Arc<impl Filesystem>) -> io::Result<()> {
    let memory = slots::map(&device.memory, config)?;
    let (held, free): (Vec<_>, Vec<_>) =
        memory.slots.into_iter().partition(|s| s.header().is_some());
    let (waited, unused): (Vec<_>, Vec<_>) = memory
        .parked
        .into_iter()
        .partition(|s| s.header().is_some());
    let shared = Arc::new(Shared {
        device: device.fuse,
        slots: Arc::new(Pool::new(free)),
        parked: Arc::new(Pool::new(unused)),
        spare: Mutex::new(memory.spare),
        room: Mutex::default(),
        count: config.slots,
    });
    let server = Arc::new(Server {
        shared,
        filesystem,
        config,
    });
    server.recover(held, waited);
    let (ended, first) = mpsc::channel();
    for _ in 0..config.slots {
        let (server, ended) = (Arc::clone(&server), ended.clone());
        thread::Builder::new().spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| server.read()));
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
    config: Config,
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
                eprintln!(
                    "glidenfs-client: request {} (opcode {}) was in flight at {MOST_TRIES} deaths; answering EIO",
                    header.unique, header.opcode
                );
                let failed = Errno::IO.raw_os_error().wrapping_neg();
                self.shared.answer(slot, failed, &[]);
                continue;
            }
            self.dispatch(slot, true);
        }
    }

    fn read(&self) -> io::Result<()> {
        loop {
            let mut slot = self.shared.slots.take();
            match slot.read(self.shared.device.as_fd()) {
                Ok(()) => self.dispatch(slot, false),
                // The request was interrupted before it could be read.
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
        if header.opcode == opcode::INIT {
            self.init(request);
        } else {
            self.filesystem.handle(request);
        }
    }

    fn init(&self, request: Request) {
        let Some(offer) = abi::InitIn::read(request.body()) else {
            return request.fail(Errno::PROTO);
        };
        let reply: [u8; abi::INIT_OUT] = abi::InitOut::answer(offer, self.config).bytes();
        request.reply(&reply);
    }

    /// INTERRUPT is the transport's: it ends a wait. One that overtook its
    /// request is sent again by the kernel, which is what EAGAIN asks.
    fn interrupt(&self, slot: Slot) {
        let target = slot.body().first_chunk().map(|b| u64::from_ne_bytes(*b));
        if target.is_some_and(|t| self.shared.interrupt(t)) {
            return slot.free();
        }
        let again = Errno::AGAIN.raw_os_error().wrapping_neg();
        self.shared.answer(slot, again, &[]);
    }
}
