//! The GlideNFS client that runs inside a sandbox.
//!
//! So far this is its FUSE transport, [`fuse`]: a file system process that can
//! be killed at any instant and replaced without a program seeing an error.
pub mod cache;
pub mod fuse;
pub mod privileges;
pub mod supervisor;
