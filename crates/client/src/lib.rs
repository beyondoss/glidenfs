//! The GlideNFS client that runs inside a sandbox.
//!
//! So far this is its FUSE transport, [`fuse`]: a file system process that can
//! be killed at any instant and replaced without a program seeing an error; and
//! its NFSv4.1 client, [`nfs`], for our server only. Nothing joins them yet.
pub mod fuse;
pub mod nfs;
