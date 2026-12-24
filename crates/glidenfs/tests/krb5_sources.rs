//! Connection admission on a Kerberos listener over real TCP and a real
//! RPCSEC_GSS client (verify/isolation-design.md M4). One source address may
//! hold [`CONNECTIONS_PER_SOURCE`] connections, so Linux `nconnect` stays
//! legal and one address cannot take the listener. Run under
//! `verify/kerberos.sh`; without the realm the listener never starts and the
//! test fails.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use glidenfs_kernels::admission::{CONNECTIONS_PER_SOURCE, ESTABLISHED_PER_PRINCIPAL};
use std::{
    io::{Error, ErrorKind, Result, Write},
    net::{Ipv4Addr, TcpStream},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use support::{
    BOTH, Reply, STOP, Signed, connect_from, eventually, free_port, record, send, serial, start,
    start_granting, words,
};

/// One more connection of the same mount, as Linux `nconnect` opens it: a
/// new TCP connection that signs its first call under the first
/// connection's context (contexts belong to the export, not to a socket).
fn nconnect(first: &mut Signed, port: u16, seq: u32) -> Result<TcpStream> {
    let mut stream = connect_from(port, Ipv4Addr::LOCALHOST, None)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    send(
        &mut stream,
        &Signed::null_call(&mut first.ctx, &first.handle, seq)?,
    )?;
    Reply(&record(&mut stream)?).accepted(seq)?;
    Ok(stream)
}

/// T2.4 (M4): 32 authenticated connections from one address are served; the
/// 33rd gets no reply; closing one frees its place (liveness). They share
/// one context, as an `nconnect` mount does: one principal holds at most
/// [`ESTABLISHED_PER_PRINCIPAL`] contexts, so 32 connections must not need 32.
#[test]
fn a_kerberos_listener_caps_one_source_address() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start("krb5-sources", &[port])?;
    let mut first = eventually(port, Duration::from_secs(10))?;
    let mut held = Vec::new();
    for seq in 3..(3 + u32::try_from(CONNECTIONS_PER_SOURCE - 1).map_err(Error::other)?) {
        held.push(nconnect(&mut first, port, seq)?);
    }
    let refused = nconnect(&mut first, port, 100);
    let released = held.pop();
    drop(released);
    // Closing frees the place when the server's accept loop observes the close,
    // not at the instant of `drop`: liveness, so poll (fresh sequence per try).
    let mut again = nconnect(&mut first, port, 101);
    for seq in 102..202 {
        if again.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        again = nconnect(&mut first, port, seq);
    }
    // Another source address is unaffected by the first one's cap.
    let other = Signed::connect_from(port, peer(2));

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
    assert!(other.is_ok(), "{:?}", other.err().map(|e| e.to_string()));
    Ok(())
}

/// The listener's pre-authentication deadline.
const DEADLINE: Duration = Duration::from_secs(5);
/// The soonest a cut at [`DEADLINE`] can be seen, clocks being coarse.
const CUT_OFF_FROM: Duration = Duration::from_secs(4);

/// Stop the listener and report its own exit error, if any.
fn finish(server: std::thread::JoinHandle<Result<()>>) -> Result<()> {
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))?
}

fn peer(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, n)
}

/// Pre-authentication denial of service. Attack: one address opens as many
/// silent TCP connections as it can to a Kerberos listener, holding the
/// listener's whole pre-authentication pool so that no other address can
/// authenticate. Guarantee (ARCHITECTURE.md "Who can access a volume?"): an
/// unauthenticated peer holds only bounded resources, and one address cannot
/// take the listener from the others. A second address still authenticates.
#[test]
fn a_silent_source_cannot_fill_the_pre_auth_pool() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start("krb5-preauth-source", &[port])?;
    // The listener is up once a connection from the victim's address works.
    drop(eventually(port, Duration::from_secs(10))?);
    let silent: Vec<_> = (0..32)
        .map(|_| connect_from(port, peer(2), None))
        .collect::<Result<_>>()?;
    let victim = Signed::connect(port);
    drop(silent);
    finish(server)?;
    assert!(
        victim.is_ok(),
        "another address was locked out: {:?}",
        victim.err()
    );
    Ok(())
}

/// One reply-less RPC NULL under AUTH_NONE, repeated to fill a buffer.
fn null_calls() -> Vec<u8> {
    let mut record = Vec::new();
    words(
        &mut record,
        &[0x8000_0028, 7, 0, 2, 100_003, 4, 0, 0, 0, 0, 0],
    );
    record.repeat(20_000)
}

/// Attack: a peer sends NULL calls and never reads the replies, so the
/// server blocks in `write`. The pre-authentication deadline (5 s, RFC 2203
/// negotiation included) bounds the whole connection, not only its reads: a
/// peer that never reads loses its slot, and another address then
/// authenticates.
///
/// A flooder attacked if the server stopped taking its bytes: its write
/// stalled, or, on a machine too slow to show the stall first, the server cut
/// it off at the deadline.
#[test]
fn a_peer_that_never_reads_loses_its_pre_auth_slot() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start("krb5-preauth-write", &[port])?;
    drop(eventually(port, Duration::from_secs(10))?);
    let flood = null_calls();
    // Four addresses at the per-source cap fill the 16-slot pool.
    let flooders: Vec<_> = (2..6)
        .flat_map(|n| (0..4).map(move |_| n))
        .map(|n| {
            let flood = flood.clone();
            std::thread::spawn(move || -> Result<bool> {
                let started = Instant::now();
                let mut stream = connect_from(port, peer(n), Some(4096))?;
                stream.set_write_timeout(Some(Duration::from_millis(500)))?;
                // Write until the server stops reading: it is blocked in write.
                for _ in 0..4096 {
                    if let Err(e) = stream.write_all(&flood) {
                        let attacked = match e.kind() {
                            ErrorKind::WouldBlock | ErrorKind::TimedOut => true,
                            // Cut off, and not before the deadline.
                            ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
                                started.elapsed() >= CUT_OFF_FROM
                            }
                            _ => false,
                        };
                        // Hold the connection open, unread, until the test ends.
                        std::thread::sleep(Duration::from_secs(12));
                        return Ok(attacked);
                    }
                }
                Ok(false)
            })
        })
        .collect();
    // Past the 5 second deadline, with every peer still not reading.
    std::thread::sleep(Duration::from_secs(8));
    let victim = Signed::connect(port);
    let mut attacked = true;
    for flooder in flooders {
        attacked &= flooder
            .join()
            .map_err(|_| Error::other("flooder panicked"))??;
    }
    finish(server)?;
    assert!(attacked, "a flooder never held up the server's writes");
    assert!(
        victim.is_ok(),
        "non-reading peers still hold the pool: {:?}",
        victim.err()
    );
    Ok(())
}

/// The child half of the next test: connects as the principal in the
/// ccache the parent chose, and fails unless a context is established.
#[test]
fn child_connects_as_the_caller_in_its_environment() -> Result<()> {
    let Ok(port) = std::env::var("GLIDENFS_CHILD_PORT") else {
        // Run alone, nothing to do: the parent test starts this one.
        return Ok(());
    };
    let port = port.parse().map_err(Error::other)?;
    Signed::connect(port).map(drop)
}

/// Attack: one member of the grant (alice) establishes contexts until the
/// export's table is full, so no other member can ever establish. Guarantee:
/// "contexts, windows and grants are per export" and one grant member is not
/// the whole grant: alice stops at her per-principal cap, and bob, the other
/// member, still establishes.
#[test]
fn one_principal_cannot_fill_the_export_with_contexts() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start_granting("krb5-principal-cap", &[port], BOTH)?;
    let mut held = vec![eventually(port, Duration::from_secs(10))?];
    // Two addresses, so the per-source connection cap is not what stops her.
    for attempt in 0..(2 * CONNECTIONS_PER_SOURCE) {
        let source = peer(1 + u8::try_from(attempt % 2).map_err(Error::other)?);
        match Signed::connect_from(port, source) {
            Ok(client) => held.push(client),
            Err(_) => break,
        }
    }
    let bob_ccache =
        std::env::var("GLIDENFS_BOB_CCACHE").map_err(|e| Error::other(format!("bob: {e}")))?;
    let bob = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "child_connects_as_the_caller_in_its_environment",
            "--test-threads=1",
        ])
        .env("KRB5CCNAME", bob_ccache)
        .env("GLIDENFS_CHILD_PORT", port.to_string())
        .output()?;
    let count = held.len();
    drop(held);
    finish(server)?;
    assert_eq!(
        count, ESTABLISHED_PER_PRINCIPAL,
        "alice established {count} contexts"
    );
    assert!(
        bob.status.success(),
        "bob was locked out: {}",
        String::from_utf8_lossy(&bob.stdout)
    );
    Ok(())
}

/// Attack: a peer sends a valid record marker and then one body byte every
/// 250 ms, so no single read ever waits long. The pre-authentication
/// deadline (5 s, RFC 2203 negotiation included) is a total for the
/// connection, not per read: the dripper is cut off at about 5 s, not kept
/// alive by each byte. Authenticating lifts the deadline: an established
/// connection stays open past it.
#[test]
fn a_peer_that_drips_bytes_loses_its_pre_auth_slot() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start("krb5-preauth-drip", &[port])?;
    let mut established = eventually(port, Duration::from_secs(10))?;
    let mut slow = connect_from(port, peer(3), None)?;
    let started = Instant::now();
    // A last fragment of 256 bytes, which the peer never completes.
    slow.write_all(&0x8000_0100_u32.to_be_bytes())?;
    let cut_off = loop {
        if started.elapsed() > 2 * DEADLINE {
            break None;
        }
        if let Err(e) = slow.write_all(b"x") {
            break Some(e);
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    let took = started.elapsed();
    established.null(3)?;
    finish(server)?;
    assert!(cut_off.is_some(), "a dripping peer outlived {took:?}");
    assert!(
        took >= CUT_OFF_FROM,
        "cut off early: {took:?}"
    );
    assert!(took < 2 * DEADLINE, "cut off late: {took:?}");
    Ok(())
}
