//! GlideNFS is a userspace NFSv4.1 server project.
//!
//! One process serves every volume. `server` takes the control socket's
//! commands and admits connections, `rpc` carries records, `nfs` runs COMPOUNDs
//! against `session` (clients, slots, leases) and `volume` (files). `add` is
//! the one command that needs the host's privilege, and it ends.
//!
//! The local listener is experimental. Only use private test fixtures.
//!
//! Even documentation examples must fail to compile if they try to weaken
//! the unsafe code policy.
//!
//! ```compile_fail,E0453
//! #![warn(unsafe_code)]
//! ```
// Tests build their trees with std::fs; production code is what `clippy.toml`
// holds to the disk module.
// One process serves every volume, so a panic in shipped code ends all of
// their requests: arithmetic says what it does at its bounds, and nothing
// asserts.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::disallowed_macros)
)]
#![cfg_attr(test, allow(clippy::disallowed_methods))]
// Rustdoc compiles examples as separate crates outside Cargo's lint settings.
#![doc(test(attr(forbid(unsafe_code), deny(unused_must_use))))]

// What each module may import: verify/duvet/test_layering.py.
// The codec and status codes both ends share, under the names modules use.
use glidenfs_wire::{status, xdr};

// Lane ONE or LOOP rewrites it: the batch removes this.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::disallowed_methods
)]
mod add;
mod admission;
mod budget;
mod buffers;
mod core;
mod digest;
mod export;
mod fence;
mod ids;
mod lease;
mod limits;
mod random;
mod report;
/// Test hooks. Outside tests every call is empty.
#[cfg(test)]
mod seam;
#[cfg(not(test))]
#[path = "seam/off.rs"]
mod seam;
mod sync;
#[cfg(test)]
mod testing;
mod wake;

// Lane ONE or LOOP rewrites it: the batch removes this.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::disallowed_methods
)]
mod rpc;
mod server;
/// Shorten the lease in this process. Fixture builds only.
#[cfg(feature = "fixture")]
pub use core::fixture_parked_requests;
#[cfg(feature = "fixture")]
pub use lease::set_fixture_lease_seconds;
#[cfg(any(test, feature = "fixture"))]
pub use server::serve_until;

/// The binary's arguments: `add ...` ([`add`]), or the server's
/// (`server::run`), which serves until `stop`.
pub fn run(
    args: &[std::ffi::OsString],
    stop: &std::sync::atomic::AtomicBool,
) -> std::io::Result<()> {
    match args.split_first() {
        Some((first, rest)) if first == "add" => add::run(rest),
        // A fixture's server also takes its volumes on the command line.
        #[cfg(feature = "fixture")]
        Some((first, _)) if first != "--control" => serve_until(args, stop),
        _ => server::run(args, stop),
    }
}

/// A malformed or corrupt input, named by `what`: the one `InvalidData` error
/// every module that rejects stored or received bytes builds.
pub(crate) fn invalid(what: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

mod descriptors;
mod handover;
// Lane ONE or LOOP rewrites it: the batch removes this.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::disallowed_methods
)]
mod identity;
mod nfs;
mod owner;
// Lane ONE or LOOP rewrites it: the batch removes this.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::disallowed_methods
)]
mod pool;
mod session;

mod volume;

/// Make a write that crosses RLIMIT_FSIZE fail with EFBIG. The default
/// action for SIGXFSZ would end the process and with it every export.
pub fn ignore_file_size_signal() -> std::io::Result<()> {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGXFSZ, flag).map(drop)
}
