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
//! A request that must wait for something leaves its slot for a parked area
//! in the same file ([`Request::wait`]), so waiting programs never stop the
//! request that would free them from being read. What is locked and why is in
//! `slots.rs`; `vm.compact_unevictable_allowed=0` keeps compaction from moving
//! it. `tests/restart.rs` kills the server under compaction.
//!
//! What a successor cannot recover, and the file system must keep elsewhere:
//! whatever it told the kernel that the kernel will name again (node ids,
//! file handles), and what a request that is not safe to repeat already did,
//! found by [`Request::unique`].
mod abi;
mod call;
mod notify;
pub mod reply;
mod request;
mod server;
mod slots;

pub use abi::{Header, flag, fopen, opcode};
pub use call::{Call, Changes, Lock};
pub use notify::Notifier;
pub use request::{Request, Waiting};
pub use server::serve;
use std::{fs::File, io, os::fd::OwnedFd, path::Path};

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

impl Device {
    /// The device and slots a parent handed over as stdin and stdout. Stdout
    /// becomes stderr, so that nothing printed lands in the slots.
    pub fn inherited() -> io::Result<Self> {
        let device = Self {
            fuse: rustix::io::dup(rustix::stdio::stdin())?,
            memory: rustix::io::dup(rustix::stdio::stdout())?,
        };
        rustix::stdio::dup2_stdout(rustix::stdio::stderr())?;
        Ok(device)
    }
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
    /// Answer `request`, now or later, from any thread. One answered later
    /// keeps its slot until then: if it waits on something another request
    /// does, give the slot back with [`Request::wait`]. INTERRUPT never comes
    /// here.
    fn handle(&self, request: Request);
}
