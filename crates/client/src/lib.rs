//! The GlideNFS client that runs inside a sandbox.
//!
//! So far these are its parts: [`fuse`], a file system process that can be
//! killed at any instant and replaced without a program seeing an error;
//! [`supervisor`], which keeps one running; [`nfs`], its NFSv4.1 client for
//! our server only; and, for folders the sandbox owns, [`kept`] (what outlives
//! a worker), [`ring`] (the log of changes), [`tree`] (the objects the guest
//! kernel knows) and [`holder`] (the ownership kernels over the log). Nothing
//! serves FUSE requests from them yet.
pub mod cache;
pub mod fuse;
pub mod holder;
pub mod kept;
pub mod link;
pub mod mount;
pub mod nfs;
pub mod notices;
pub mod owner;
pub mod privileges;
pub mod probe;
pub mod ring;
pub mod supervisor;
mod sync;
pub mod tree;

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
