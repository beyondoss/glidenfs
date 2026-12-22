//! Cross-export attacks on Kerberos listeners over real TCP and a real
//! RPCSEC_GSS client (verify/isolation-design.md T1.3, T1.4). Run under
//! `verify/kerberos.sh`; without the realm no listener starts and the tests
//! fail.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use std::{
    io::{Error, ErrorKind, Read, Result, Write},
    net::TcpStream,
    sync::atomic::Ordering,
    time::Duration,
};
use support::{Controlled, STOP, Signed, eventually, free_port, record, send, start};

/// What a server sends for one call on a fresh connection to `port`: the
/// reply record, or nothing when the connection is closed unanswered.
fn probe(port: u16, call: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    let len = u32::try_from(call.len()).map_err(Error::other)?;
    stream.write_all(&(0x8000_0000 | len).to_be_bytes())?;
    stream.write_all(call)?;
    let mut reply = Vec::new();
    // A refusal is a reject record, or a close or reset with no bytes.
    let _ = stream.read_to_end(&mut reply);
    Ok(reply)
}

/// T1.3 (M1): a context handle minted on A, with the context's own keys,
/// is replayed on B. B answers exactly as it answers a handle nobody ever
/// minted (RFC 2203 section 5.3.3.3 gives no oracle for another export's
/// contexts), and neither export's contexts are disturbed (liveness).
#[test]
fn a_context_handle_minted_on_one_export_is_rejected_on_another() -> Result<()> {
    let (pa, pb) = (free_port()?, free_port()?);
    let server = start("krb5-handle-replay", &[pa, pb])?;
    let work = || -> Result<()> {
        let mut on_a = eventually(pa, Duration::from_secs(10))?;
        let replayed = Signed::null_call(&mut on_a.ctx, &on_a.handle, 3)?;
        let unknown = Signed::null_call(&mut on_a.ctx, &[0x5a; 16], 3)?;
        let (foreign, never) = (probe(pb, &replayed)?, probe(pb, &unknown)?);
        assert!(
            foreign == never,
            "B told an A handle from an unminted one: {foreign:?} vs {never:?}"
        );
        // Not accepted: an accepted reply has the (xid, REPLY, MSG_ACCEPTED,
        // verifier flavor, length 0 or more) shape with accept_stat SUCCESS.
        assert_ne!(foreign.get(8..12), Some(&[0, 0, 0, 0][..]), "B accepted it");
        // Neither export lost a context: A still serves, B still admits.
        on_a.null(3)?;
        eventually(pb, Duration::from_secs(10))?.null(3)?;
        Ok(())
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}

/// T1.4 (M5): export A is revoked while an authenticated connection is
/// mid-pipeline. Calls admitted before the revoke complete; the next call
/// gets no reply and A admits no new context. B, granted the same principal,
/// keeps serving its open connection and new ones (liveness).
#[test]
fn revoking_one_export_cuts_off_its_open_connection_and_leaves_the_other() -> Result<()> {
    let (pa, pb) = (free_port()?, free_port()?);
    let mut server = Controlled::start(&[pa, pb])?;
    let mut on_a = eventually(pa, Duration::from_secs(10))?;
    let mut on_b = eventually(pb, Duration::from_secs(10))?;
    // A second admitted connection, which will send an RPC REPLY record.
    let mut replier = eventually(pa, Duration::from_secs(10))?;
    // Mid-pipeline: three calls sent back to back, replies not yet read.
    for seq in 3..6 {
        on_a.send_null(seq)?;
    }
    for seq in 3..6 {
        on_a.read_null(seq)?;
    }
    // RFC 5531 section 8: a REPLY matches a call by xid; one that matches no
    // call of ours is dropped and the connection keeps serving.
    send(
        &mut replier.stream,
        &[8, 1, 0, 0, 0].map(u32::to_be_bytes).concat(),
    )?;
    replier.null(3)?;
    server.revoke(pa)?;
    // The very next call on the open connection is refused.
    on_a.send_null(6).ok();
    assert!(on_a.read_null(6).is_err(), "A answered after the revoke");
    assert!(
        Signed::connect(pa).is_err(),
        "A admitted a new context after the revoke"
    );
    // RFC 5531 section 9: a REPLY record (msg_type 1) carries no call, so it
    // never meets the revocation check; the connection is still closed and
    // nothing is written back. The close must be an end of stream or a reset,
    // not the client's own read timeout.
    send(
        &mut replier.stream,
        &[9, 1, 0, 0, 0].map(u32::to_be_bytes).concat(),
    )?;
    let closed = record(&mut replier.stream).err().map(|e| e.kind());
    assert!(
        matches!(
            closed,
            Some(
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
            )
        ),
        "a revoked connection kept serving a REPLY record: {closed:?}"
    );
    // B is untouched.
    on_b.null(3)?;
    eventually(pb, Duration::from_secs(10))?.null(3)?;
    Ok(())
}
