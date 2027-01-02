//! The GlideNFS client that runs inside a sandbox.
//!
//! [`mount`] is the file system a program sees. A file it is not lent is read
//! and written at the server; in a lent folder the answer is made here and each
//! change goes to a log that is sent later. The process that serves it can be
//! killed at any instant and replaced without a program seeing an error, if the
//! service manager keeps its descriptors.
//!
//! Under it: [`mounts`] (the one process, and what of each mount the service
//! manager keeps for its successor), [`fuse`] (the transport), [`nfs`] (the NFSv4.1 client, for our server only),
//! [`kept`] (what outlives a process), [`ring`] (the log), [`tree`] (the
//! objects the guest kernel knows), [`holder`] and [`owner`] (the ownership
//! kernels over the log), [`link`] (the line that sends it) and [`cache`] (what
//! the guest kernel may answer without us).
// One process serves every mount, so a panic in shipped code ends a mount at
// best: nothing asserts, and clippy.toml lists the calls that panic.
#![cfg_attr(not(test), deny(clippy::disallowed_macros))]
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod cache;
pub mod control;
pub mod fuse;
mod haltpoll;
pub mod holder;
pub mod kept;
pub mod link;
mod metrics;
pub mod mount;
pub mod mounts;
pub mod nfs;
pub mod notices;
pub mod owner;
pub mod platform;
mod pool;
pub mod privileges;
pub mod probe;
pub mod ring;
pub mod service;
mod sync;
mod syncer;
pub mod tree;
mod wait;

/// The first 8 bytes of the hash of `bytes`.
pub(crate) fn hash64(bytes: &[u8]) -> u64 {
    let hash = blake3::hash(bytes);
    let first = hash.as_bytes().first_chunk();
    first.map_or(0, |b| u64::from_le_bytes(*b))
}

/// One line for whoever watches the process.
pub(crate) fn log(line: std::fmt::Arguments<'_>) {
    use std::io::Write;
    // Nothing can be done for a line that cannot be written.
    drop(writeln!(std::io::stderr(), "glidenfs-client: {line}"));
}
