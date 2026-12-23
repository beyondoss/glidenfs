//! RPCSEC_GSS context creation refusals over real TCP and a real Kerberos
//! client (mutation-sweep kills for `Acceptor::establish` and
//! `Acceptor::complete`). Run under `verify/kerberos.sh`; without the realm no
//! listener starts and the tests fail.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use libgssapi::{
    context::{ClientCtx, CtxFlags},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
};
use std::net::Ipv4Addr;
use std::{
    io::{Error, Result},
    net::TcpStream,
    sync::atomic::Ordering,
    time::Duration,
};
use support::{
    INIT, OP_NOT_IN_SESSION, Reply, SERVICE, STOP, Signed, call_header, eventually, free_port, opaque, record, send,
    serial, start, words,
};

/// RFC 8881 §18.21.
const PUTROOTFH: u32 = 24;

/// Whether the server accepts one creation request: the first RPCSEC_GSS
/// INIT of a fresh Kerberos context that asks for `want`, carrying `handle`
/// in its credential. A refusal is a reject record or a close with no reply.
fn accepted(port: u16, handle: &[u8], want: CtxFlags) -> Result<bool> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let target =
        Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(Error::other)?;
    let mut ctx = ClientCtx::new(None, target, want, Some(GSS_MECH_KRB5));
    let token = ctx
        .step(None, None)
        .map_err(Error::other)?
        .ok_or_else(|| Error::other("no INIT token"))?;
    let mut cred = Vec::new();
    words(&mut cred, &[1, INIT, 0, 1]);
    opaque(&mut cred, handle)?;
    let mut call = call_header(1, &cred)?;
    words(&mut call, &[0, 0]);
    opaque(&mut call, &token)?;
    send(&mut stream, &call)?;
    match record(&mut stream) {
        Ok(bytes) => Ok(Reply(&bytes).accepted(1).is_ok()),
        Err(_) => Ok(false),
    }
}

/// RFC 2203 section 5.2.2: "In the first creation request, the handle field
/// is NULL (opaque data of zero length)." A first INIT that names a handle is
/// no creation request, so it creates no context; the same call with the
/// empty handle does (the control that keeps the refusal honest). Mutual
/// authentication is the initiator's choice and no requirement of RFC 2203
/// (a stock rpc.gssd does not ask for it): a context without it is created
/// too. A delegated credential is refused.
#[test]
fn a_creation_request_needs_a_null_handle_and_no_delegation() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start("krb5-context-creation", &[port])?;
    let work = || -> Result<()> {
        // Wait for the listener with a full signed round trip.
        drop(eventually(port, Duration::from_secs(10))?);
        let both = CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_INTEG_FLAG;
        let cases: [(&str, &[u8], CtxFlags, bool); 4] = [
            ("empty handle, mutual and integrity", &[], both, true),
            ("a handle in the first INIT", &[0x5a; 16], both, false),
            (
                "integrity without mutual",
                &[],
                CtxFlags::GSS_C_INTEG_FLAG,
                true,
            ),
            // The client forwards its ticket-granting ticket: a delegated
            // credential is a credential the server must not hold.
            ("delegation", &[], both | CtxFlags::GSS_C_DELEG_FLAG, false),
        ];
        for (what, handle, want, expect) in cases {
            let got = accepted(port, handle, want)?;
            if got != expect {
                return Err(Error::other(format!(
                    "{what}: accepted {got}, expected {expect}"
                )));
            }
        }
        // Without mutual authentication the context carries both protected
        // services (RFC 2203 §5.3.2), and the client has checked the server's
        // verifier before it uses either (`connect_asking`). Each call is run:
        // the answer is the COMPOUND's own.
        let want = CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_CONF_FLAG;
        let mut client = Signed::connect_asking(port, Ipv4Addr::LOCALHOST, None, want)?;
        let (status, _) = client.compound_ops(3, 1, &[PUTROOTFH])?;
        if status != OP_NOT_IN_SESSION {
            return Err(Error::other(format!("krb5i PUTROOTFH: {status}")));
        }
        client.private_putrootfh(4)
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}
