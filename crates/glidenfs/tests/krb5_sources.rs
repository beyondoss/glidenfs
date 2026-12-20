//! Connection admission on a Kerberos listener over real TCP and a real
//! RPCSEC_GSS client (verify/isolation-design.md M4). One source address may
//! hold [`CONNECTIONS_PER_SOURCE`] connections, so Linux `nconnect` stays
//! legal and one address cannot take the listener. Run under
//! `verify/kerberos.sh`; without the realm the listener never starts and the
//! test fails.
#![cfg(feature = "krb5i")]

mod support;

use glidenfs_kernels::admission::CONNECTIONS_PER_SOURCE;
use std::{
    io::{Error, Result},
    sync::atomic::Ordering,
    time::Duration,
};
use support::{STOP, Signed, eventually, start};

/// T2.4 (M4): 32 authenticated connections from one address are served; the
/// 33rd gets no reply; closing one frees its place (liveness).
#[test]
fn a_kerberos_listener_caps_one_source_address() -> Result<()> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let server = start("krb5-sources", &[port])?;
    let mut held = Vec::new();
    for _ in 0..CONNECTIONS_PER_SOURCE {
        held.push(eventually(port, Duration::from_secs(10))?);
    }
    let refused = Signed::connect(port);
    let released = held.pop();
    drop(released);
    let again = eventually(port, Duration::from_secs(10));

    STOP.store(true, Ordering::Release);
    let ended = server
        .join()
        .map_err(|_| Error::other("server thread panicked"))?;
    ended?;
    assert!(
        refused.is_err(),
        "connection {} was served",
        CONNECTIONS_PER_SOURCE + 1
    );
    assert!(again.is_ok(), "{:?}", again.err());
    Ok(())
}
