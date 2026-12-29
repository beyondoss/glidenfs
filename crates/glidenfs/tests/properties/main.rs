//! Property tests for the NFSv4.1 server, driven over TCP like a client.
//!
//! The server under test is the public [`glidenfs::serve_until`] entry point
//! on a loopback port. Each property starts from a fresh session and cleans up
//! the state it made. The budget and the seed are set once, in [`settings`].
//! `HEGEL_TEST_CASES` raises the budget (`mise run test:props`).
//!
//! `generators` holds every strategy. `wire` holds the client: XDR, RPC
//! framing, session setup and the operation encoders.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]

mod callbacks;
mod codec;
mod commit;
mod generators;
mod locks;
mod malformed;
mod model;
mod optional;
mod sessions;
mod settings;
mod stateids;
mod tenants;
mod wire;

pub(crate) use settings::{settings, slow_settings};
pub(crate) use wire::Res;

/// Turn a property body's verdict into a test failure that shows the reason.
/// A server thread that died is a failure too.
pub(crate) fn check(body: impl FnOnce() -> Res<()>) {
    assert_eq!(body().and_then(|()| wire::server_alive()), Ok(()));
}
