//! Wire tests that need a server the shared harness cannot give: one that
//! restarts on the same backing store (RFC 8881 §8.4.2), one whose lease runs
//! out in seconds (§8.3), and one with several exports (§4.2.2). Each
//! expectation comes from the RFC sentences quoted above its test, or from
//! the isolation design where the RFC is silent. Rows: `verify/audit/`
//! io-recovery.md (G-05, G-06, G-10, G-11, G-21, G-23, G-27, SS-03, SS-10)
//! and locking-isolation.md (LK-51, TI-09, TI-10, TI-19, TI-26, TI-27).
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    reason = "test client over the shared wire helpers"
)]

#[path = "../properties/generators/mod.rs"]
mod generators;
#[path = "../lock_rfc/ops.rs"]
mod ops;
mod server;
#[path = "../properties/settings.rs"]
mod settings;
#[path = "../properties/wire.rs"]
mod wire;

mod control;
mod damaged;
mod descriptors;
mod grace;
mod grant;
mod handover;
mod handover_damaged;
mod hostile;
mod launched;
mod launcher;
mod limited;
mod measured;
mod ports;
mod random_handover;
mod readonly;
mod restored;
mod resume;
mod rfc_li;
mod session;
mod tenants;

/// Status codes (RFC 8881 §15.1) and operation numbers (§16.2.1) the shared
/// wire client has no use for.
pub(crate) mod rfc {
    pub(crate) const NOENT: u32 = 2;
    pub(crate) const BADHANDLE: u32 = 10001;
    pub(crate) const GRACE: u32 = 10013;
    pub(crate) const SHARE_DENIED: u32 = 10015;
    pub(crate) const CLID_INUSE: u32 = 10017;
    pub(crate) const STALE_CLIENTID: u32 = 10022;
    pub(crate) const NO_GRACE: u32 = 10033;
    pub(crate) const RECLAIM_CONFLICT: u32 = 10035;
    pub(crate) const BADNAME: u32 = 10041;
    pub(crate) const BADSESSION: u32 = 10052;
    pub(crate) const COMPLETE_ALREADY: u32 = 10054;
    pub(crate) const NOFILEHANDLE: u32 = 10020;
    pub(crate) const SECINFO: u32 = 33;
    pub(crate) const SECINFO_NO_NAME: u32 = 52;
}

use std::time::{Duration, Instant};
use wire::{Client, Enc, Res};

/// SEQUENCE alone: renews the client's lease (RFC 8881 §8.3) and nothing else.
fn renew(c: &mut Client) -> Res<()> {
    c.run(&Enc::default(), 0).map(drop)
}

/// Keep `c` leased for `span` by renewing it every quarter second.
fn stay_alive(c: &mut Client, span: Duration) -> Res<()> {
    let end = Instant::now() + span;
    while Instant::now() < end {
        renew(c)?;
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}
