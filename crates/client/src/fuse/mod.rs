//! A minimal FUSE transport over `/dev/fuse`, for one property: the process
//! that serves may die at any instant and a successor finishes what it held.
//!
//! Two processes. The parent mounts and keeps the device and a memory file
//! ([`attach`]); it serves nothing. The child ([`serve`]) reads each request
//! into a buffer mapped from the memory file, so the request is outside the
//! dying process from the moment the kernel has copied it. A successor finds
//! every unanswered one there and hands it to the file system again, marked
//! [`Request::recovered`]; answering one the dead process had answered already
//! is harmless (the kernel says ENOENT).
//!
//! The kernel copies into and out of the server's memory, and a copy that
//! meets a missing page while SIGKILL is pending fails the program's call with
//! EIO. So the server's memory is never missing: every slot is pre-faulted in
//! each new process, all of it is locked, and compaction may not move locked
//! pages (`vm.compact_unevictable_allowed=0`: page migration otherwise makes a
//! locked page briefly absent). `tests/restart.rs` kills the server under
//! compaction.
//!
//! What a successor cannot recover, and the file system must keep elsewhere:
//! whatever it told the kernel that the kernel will name again (node ids,
//! file handles), and what a request that is not safe to repeat already did,
//! found by [`Request::unique`].
mod abi;
mod call;
mod notify;
pub mod reply;
mod slots;

pub use abi::{Header, flag, fopen, opcode};
use abi::{INIT_OUT, InitOut};
pub use call::{Call, Changes, Lock};
pub use notify::Notifier;
use slots::{Slot, Slots};
use std::{
    fs::File,
    io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    sync::Arc,
    thread,
};

/// What both processes must agree on.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Requests that can be held at once, and the threads that read them.
    pub slots: usize,
    /// The largest WRITE and READ, at most 1 MiB.
    pub max_write: u32,
    /// The [`flag`]s asked of the kernel.
    pub flags: u32,
}

/// What the parent keeps so that a server can be started, and started again.
pub struct Device {
    /// `/dev/fuse`, mounted.
    pub fuse: OwnedFd,
    /// The request slots.
    pub memory: OwnedFd,
}

/// Mount at `target` and make the slots. The caller then opens nothing on the
/// mount: a successor it starts would close that file while it has no server,
/// and both would wait for ever. Needs CAP_SYS_ADMIN. Also stops
/// compaction moving locked memory, for the whole machine.
pub fn attach(target: &Path, config: Config) -> io::Result<Device> {
    std::fs::write("/proc/sys/vm/compact_unevictable_allowed", "0")?;
    let fuse: OwnedFd = File::options()
        .read(true)
        .write(true)
        .open("/dev/fuse")?
        .into();
    let memory = slots::memory(config)?;
    let options = format!(
        "fd={},rootmode=40000,user_id={},group_id={},allow_other,default_permissions",
        std::os::fd::AsRawFd::as_raw_fd(&fuse),
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    let options = std::ffi::CString::new(options)?;
    rustix::mount::mount(
        "glidenfs",
        target,
        "fuse",
        rustix::mount::MountFlags::NOSUID | rustix::mount::MountFlags::NODEV,
        options.as_c_str(),
    )?;
    Ok(Device { fuse, memory })
}

/// Unmount what [`attach`] mounted, at once.
pub fn detach(target: &Path) -> io::Result<()> {
    Ok(rustix::mount::unmount(
        target,
        rustix::mount::UnmountFlags::DETACH,
    )?)
}

/// What answers requests.
pub trait Filesystem: Send + Sync + 'static {
    /// Answer `request`, now or later, from any thread. A later answer keeps
    /// its slot until then.
    fn handle(&self, request: Request);
}

/// One request the kernel waits on, in its slot.
pub struct Request {
    slot: Option<Slot>,
    device: Arc<OwnedFd>,
    header: Header,
    recovered: bool,
}

impl Request {
    /// Who asks for what.
    pub fn header(&self) -> Header {
        self.header
    }

    /// The kernel's name for this request, never used twice on one mount.
    pub fn unique(&self) -> u64 {
        self.header.unique
    }

    /// A process that died held this request: it may have run, and have been
    /// answered.
    pub fn recovered(&self) -> bool {
        self.recovered
    }

    /// The arguments that follow the header.
    pub fn body(&self) -> &[u8] {
        self.slot.as_ref().map_or(&[], Slot::body)
    }

    /// What is asked, or `None` for a request this transport cannot read.
    pub fn call(&self) -> Option<Call<'_>> {
        Call::read(self.header.opcode, self.body())
    }

    /// Answer with a result.
    pub fn reply(mut self, data: &[u8]) {
        self.finish(0, data);
    }

    /// Answer with an error number.
    pub fn fail(mut self, error: rustix::io::Errno) {
        self.finish(error.raw_os_error().wrapping_neg(), &[]);
    }

    /// The kernel expects no answer (FORGET, INTERRUPT).
    pub fn done(mut self) {
        if let Some(slot) = self.slot.take() {
            slot.free();
        }
    }

    fn finish(&mut self, error: i32, data: &[u8]) {
        let Some(slot) = self.slot.take() else {
            return;
        };
        if let Err(e) = abi::answer(self.device.as_fd(), self.header.unique, error, data) {
            eprintln!(
                "glidenfs-client: a reply to {} was refused: {e}",
                self.header.unique
            );
        }
        slot.free();
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // A file system that loses a request must not leave a program hung.
        self.finish(rustix::io::Errno::IO.raw_os_error().wrapping_neg(), &[]);
    }
}

/// Serve the mount until it is unmounted: first what a dead server held, then
/// what the kernel sends. Locks all of this process's memory.
pub fn serve(device: Device, config: Config, filesystem: Arc<impl Filesystem>) -> io::Result<()> {
    rustix::mm::mlockall(rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE)?;
    let slots = Slots::map(device.memory, config)?;
    let fuse = Arc::new(device.fuse);
    let server = Server {
        device: fuse,
        config,
        filesystem,
    };
    let server = Arc::new(server);
    let mut free = Vec::new();
    let mut held = Vec::new();
    for slot in slots {
        if slot.header().is_some() {
            held.push(slot);
        } else {
            free.push(slot);
        }
    }
    // Oldest first: the order the kernel sent them.
    held.sort_by_key(|slot| slot.header().map(|h| h.unique));
    let pool = Arc::new(slots::Pool::new(free));
    for slot in held {
        server.dispatch(slot, true, &pool);
    }
    let readers: Vec<_> = (0..config.slots)
        .map(|_| {
            let (server, pool) = (Arc::clone(&server), Arc::clone(&pool));
            thread::Builder::new()
                .stack_size(READER_STACK)
                .spawn(move || server.read(&pool))
        })
        .collect::<io::Result<_>>()?;
    for reader in readers {
        reader
            .join()
            .map_err(|_panic| io::Error::other("a FUSE reader panicked"))??;
    }
    Ok(())
}

/// A reader's stack: locked memory, so no more than it needs.
const READER_STACK: usize = 256 << 10;

struct Server<F> {
    device: Arc<OwnedFd>,
    config: Config,
    filesystem: Arc<F>,
}

impl<F: Filesystem> Server<F> {
    fn read(&self, pool: &Arc<slots::Pool>) -> io::Result<()> {
        loop {
            let mut slot = pool.take()?;
            match slot.read(self.device.as_fd()) {
                Ok(()) => self.dispatch(slot, false, pool),
                // The request was interrupted before it could be read.
                Err(
                    rustix::io::Errno::NOENT | rustix::io::Errno::INTR | rustix::io::Errno::AGAIN,
                ) => {
                    slot.free();
                }
                // Unmounted.
                Err(rustix::io::Errno::NODEV) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn dispatch(&self, slot: Slot, recovered: bool, pool: &Arc<slots::Pool>) {
        let slot = slot.returning_to(Arc::clone(pool));
        let Some(header) = slot.header() else {
            slot.free();
            return;
        };
        let request = Request {
            slot: Some(slot),
            device: Arc::clone(&self.device),
            header,
            recovered,
        };
        if header.opcode == opcode::INIT {
            self.init(request);
        } else {
            self.filesystem.handle(request);
        }
    }

    fn init(&self, request: Request) {
        let Some(offer) = abi::InitIn::read(request.body()) else {
            return request.fail(rustix::io::Errno::PROTO);
        };
        let reply: [u8; INIT_OUT] = InitOut::answer(offer, self.config).bytes();
        request.reply(&reply);
    }
}
