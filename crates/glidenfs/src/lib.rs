//! GlideNFS is a userspace NFSv4.1 server project.
//!
//! The local listener is experimental. Only use private test fixtures.
//!
//! Even documentation examples must fail to compile if they try to weaken
//! the unsafe code policy.
//!
//! ```compile_fail,E0453
//! #![warn(unsafe_code)]
//! ```

// Rustdoc compiles examples as separate crates outside Cargo's lint settings.
#![doc(test(attr(forbid(unsafe_code), deny(unused_must_use))))]

mod rpc;
mod server;
mod xdr;
pub use server::{serve, serve_until};

mod nfs;
mod session;

mod volume;
