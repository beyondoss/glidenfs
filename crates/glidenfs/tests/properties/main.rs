//! Property tests for the NFSv4.1 server, driven over TCP like a client.
//!
//! The server under test is the public [`glidenfs::serve_until`] entry point
//! on a loopback port. Each property starts from a fresh session and cleans up
//! the state it made. The budget and the seed are set once, in [`settings`].
//! `HEGEL_TEST_CASES` raises the budget (`mise run test:props`).
//!
//! `generators` holds every strategy. `wire` holds the client: XDR, RPC
//! framing, session setup and the operation encoders.

#[cfg(not(feature = "fixture"))]
compile_error!(
    "this test drives the trusted loopback fixture: run it with `--features fixture` (mise run check does)"
);

mod codec;
mod commit;
mod generators;
mod locks;
mod sessions;
mod stateids;
mod wire;

pub(crate) use wire::Res;

/// Cases per property when `HEGEL_TEST_CASES` is not set.
const CASES: u64 = 200;
/// The one seed every property starts from.
const SEED: u64 = 0x91de_c0de;

/// The settings every property uses: a fixed seed, a bounded budget and no
/// example database. The budget follows `HEGEL_TEST_CASES` when it is set.
pub(crate) fn settings() -> hegel::Settings {
    let settings = hegel::Settings::new()
        .seed(Some(SEED))
        .database(None)
        .suppress_health_check([hegel::HealthCheck::TooSlow]);
    if std::env::var_os("HEGEL_TEST_CASES").is_some_and(|v| !v.is_empty()) {
        settings
    } else {
        settings.test_cases(CASES)
    }
}

/// Turn a property body's verdict into a test failure that shows the reason.
/// A server thread that died is a failure too.
pub(crate) fn check(body: impl FnOnce() -> Res<()>) {
    assert_eq!(body().and_then(|()| wire::server_alive()), Ok(()));
}
