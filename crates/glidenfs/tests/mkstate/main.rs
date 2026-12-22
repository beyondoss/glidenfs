//! Wire tests that kill the mutants a whole-server mutation sweep missed in
//! the state, durability and callback modules (lane mk-state). Each
//! expectation comes from the RFC sentence quoted above its test; the
//! mutants each one kills are listed in `verify/mutants-state.md`.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    reason = "test client over the shared wire helpers"
)]

#[path = "../wirefx/limited.rs"]
mod limited;
#[path = "../lock_rfc/ops.rs"]
mod ops;
#[path = "../wirefx/server.rs"]
mod server;
#[path = "../properties/wire.rs"]
mod wire;

mod access;
mod creation;
mod durable;
mod exclusive;
mod handles;
mod locks;
mod namespace;
mod readdir;
mod session;
mod share;
mod util;
