//! A minimal FUSE transport over `/dev/fuse`, for one property: the process
//! that serves may die at any instant and a successor finishes what it held.
//!
//! One process serves every mount. What outlives it ([`attach`]) is the
//! device, a memory file and the root folder, kept by the service manager
//! ([`crate::mounts`]). [`serve`] reads each request
//! into a buffer mapped from the memory file, so the request is outside the
//! dying process from the moment the kernel has copied it. A successor finds
//! every unanswered one there and hands it to the file system again, marked
//! [`Request::recovered`]; answering one the dead process had answered already
//! is harmless (the kernel says ENOENT).
//!
//! A request that must wait for something leaves its thread
//! ([`Request::wait`]), so waiting programs never stop the request that would
//! free them from being read, and none is refused for want of a place. Where
//! it waits, and what is locked and why, is in `slots.rs`; `vm.compact_unevictable_allowed=0` keeps compaction from moving
//! it. `tests/restart.rs` kills the server under compaction.
//!
//! What a successor cannot recover, and the file system must keep elsewhere:
//! whatever it told the kernel that the kernel will name again (node ids,
//! file handles), and what a request that is not safe to repeat already did,
//! found by [`Request::unique`].
mod abi;
mod call;
mod folder;
mod mount;
mod notify;
mod refuse;
pub mod reply;
mod request;
mod server;
mod signals;
mod slots;

pub use abi::{Header, flag, fopen, opcode};
pub use call::{APPEND, Call, Changes, Lock, LockKind};
pub use mount::{Device, attach, detach};
pub(crate) use mount::{device_at, listed};
pub use notify::Notifier;
pub use refuse::refuse;
pub use request::{Calls, On, Request, Waiting};
pub use server::serve;
pub(crate) use server::start;
pub(crate) use signals::ends_wait;

/// What a process and its successor must agree on.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The most requests of the mount that run at once.
    pub slots: usize,
    /// The largest WRITE and READ, at most 1 MiB.
    pub max_write: u32,
    /// The [`flag`]s asked of the kernel.
    pub flags: u64,
}

/// What answers requests.
pub trait Filesystem: Send + Sync + 'static {
    /// Answer `request`, now or later, from any thread. One answered later
    /// keeps a reader's buffer until then: if it waits on something another
    /// request does, say so with [`Request::wait`]. INTERRUPT never comes
    /// here.
    fn handle(&self, request: Request);

    /// The thread that read `header` says so before anything runs it, and
    /// before any later request is read.
    fn taken(&self, _header: Header) {}

    /// The transport has answered `unique` itself, which [`Filesystem::handle`]
    /// will not see: whatever was kept for its answer may go.
    fn refused(&self, _header: Header) {}

    /// `_header` was answered EIO without being handed over: it was in flight
    /// at too many deaths, and nobody knows whether it ran.
    fn gave_up(&self, header: Header) {
        self.refused(header);
    }

    /// Told once, before any request: how the calls in flight are counted.
    fn serving(&self, _calls: Calls) {}
}
