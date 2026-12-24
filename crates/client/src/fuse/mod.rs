//! A minimal FUSE transport over `/dev/fuse`, for one property: the process
//! that serves may die at any instant and a successor finishes what it held.
//!
//! Two processes. The parent mounts and keeps the device and a memory file
//! ([`attach`], [`crate::supervisor`]); it serves nothing while a child can.
//! The child ([`serve`]) reads each request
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
mod mount;
mod notify;
mod refuse;
pub mod reply;
mod request;
mod server;
mod slots;

pub use abi::{Header, flag, fopen, opcode};
pub use call::{Call, Changes, Lock, LockKind};
pub use mount::{Device, attach, detach};
pub use notify::Notifier;
pub use refuse::refuse;
pub use request::{Request, Waiting};
pub use server::{serve, up};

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

/// What answers requests.
pub trait Filesystem: Send + Sync + 'static {
    /// Answer `request`, now or later, from any thread. One answered later
    /// keeps its slot until then: if it waits on something another request
    /// does, give the slot back with [`Request::wait`]. INTERRUPT never comes
    /// here.
    fn handle(&self, request: Request);

    /// The transport has answered `unique` itself, which [`Filesystem::handle`]
    /// will not see: whatever was kept for its answer may go.
    fn refused(&self, _unique: u64) {}
}
