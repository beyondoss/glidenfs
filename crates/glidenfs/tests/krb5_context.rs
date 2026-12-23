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
    INIT, INTEGRITY, OP_NOT_IN_SESSION, PRINCIPAL, PRIVACY, Reply, SERVICE, STOP, Signed,
    call_header, eventually, free_port, fresh_root, opaque, record, send, serial, start, words,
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
        let (status, _) = client.compound_as(PRIVACY, 4, 1, &[PUTROOTFH])?;
        if status != OP_NOT_IN_SESSION {
            return Err(Error::other(format!("krb5p PUTROOTFH: {status}")));
        }
        Ok(())
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}

/// RFC 8881 §18: the operations of a session and its I/O.
const EXCHANGE_ID: u32 = 42;
const CREATE_SESSION: u32 = 43;
const SEQUENCE: u32 = 53;
const GETATTR: u32 = 9;
const LOOKUP: u32 = 15;
const READ: u32 = 25;
const WRITE: u32 = 38;
/// §5.8.2.20, §5.8.2.21: maxread and maxwrite, in the first bitmap word.
const MAX_IO: u32 = (1 << 30) | (1 << 31);
/// The channel a Linux client offers: one 1 MiB transfer and its headers.
const OFFER: u32 = (1 << 20) + 4096;

/// The XDR words of an opaque.
fn packed(bytes: &[u8]) -> Result<Vec<u32>> {
    let mut wire = Vec::new();
    opaque(&mut wire, bytes)?;
    Ok(wire
        .chunks_exact(4)
        .map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]]))
        .collect())
}

fn expect(what: &str, got: (u32, Vec<u32>)) -> Result<Vec<u32>> {
    match got {
        (0, results) => Ok(results),
        (status, _) => Err(Error::other(format!("{what}: {status}"))),
    }
}

/// A session offering [`OFFER`] both ways, its one slot's next request, and
/// the signed calls made so far.
struct Session {
    client: Signed,
    id: [u32; 4],
    serial: u32,
    seq: u32,
}

impl Session {
    fn create(port: u16, owner: &[u8]) -> Result<Self> {
        let mut client = Signed::connect(port)?;
        let mut args = vec![EXCHANGE_ID, 7, 7];
        args.extend(packed(owner)?);
        args.extend([0, 0, 0]);
        let results = expect("EXCHANGE_ID", client.compound_ops(3, 1, &args)?)?;
        let [_, _, _, high, low, sequence, ..] = results[..] else {
            return Err(Error::other("EXCHANGE_ID result"));
        };
        let channel = [0, OFFER, OFFER, 4096, 16, 1, 0];
        let mut args = vec![CREATE_SESSION, high, low, sequence, 0];
        args.extend(channel);
        args.extend(channel);
        args.extend([0x4000_0000, 1, 0]);
        let results = expect("CREATE_SESSION", client.compound_ops(4, 1, &args)?)?;
        let [_, _, _, a, b, c, d, ..] = results[..] else {
            return Err(Error::other("CREATE_SESSION result"));
        };
        Ok(Self {
            client,
            id: [a, b, c, d],
            serial: 1,
            seq: 5,
        })
    }

    /// SEQUENCE, the file `v000/f` as the current filehandle, then `op`, under
    /// `service`. Returns the words of `op`'s result after its status.
    fn on_file(&mut self, service: u32, op: &[u32]) -> Result<Vec<u32>> {
        let mut args = vec![SEQUENCE];
        args.extend(self.id);
        args.extend([self.serial, 0, 0, 0, PUTROOTFH]);
        for name in [&b"v000"[..], b"f"] {
            args.push(LOOKUP);
            args.extend(packed(name)?);
        }
        args.extend_from_slice(op);
        let got = self.client.compound_as(service, self.seq, 5, &args)?;
        self.serial += 1;
        self.seq += 1;
        let results = expect("COMPOUND", got)?;
        // The count, SEQUENCE's eleven words and three results of two.
        results
            .get(1 + 11 + 6 + 2..)
            .map(<[u32]>::to_vec)
            .ok_or_else(|| Error::other("short results"))
    }
}

/// RFC 8881 section 5.8.2.21: maxwrite is the "Maximum amount of data the
/// WRITE operation will accept for this object", and section 5.8.2.20 says the
/// same of maxread for READ. A Kerberos channel is granted less than the 1 MiB
/// of the other exports, and a Linux 6.12 client sizes its WRITE by the
/// attribute alone, so what is advertised must fit: a WRITE and a READ of
/// exactly those many bytes pass under krb5i and under krb5p.
#[test]
fn a_write_of_exactly_maxwrite_fits_a_kerberos_channel() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let root = fresh_root("krb5-maxwrite-0")?;
    std::fs::write(root.join("v000/f"), b"")?;
    let args: Vec<std::ffi::OsString> = vec![
        "--krb5i".into(),
        SERVICE.into(),
        "127.0.0.1".into(),
        port.to_string().into(),
        root.clone().into_os_string(),
        PRINCIPAL.into(),
    ];
    let server = std::thread::spawn(move || glidenfs::serve_until(&args, &STOP));
    let work = || -> Result<()> {
        drop(eventually(port, Duration::from_secs(10))?);
        let mut session = Session::create(port, b"maxwrite")?;
        let attrs = session.on_file(INTEGRITY, &[GETATTR, 1, MAX_IO])?;
        let [1, MAX_IO, 16, 0, read, 0, write] = attrs[..] else {
            return Err(Error::other(format!("maxread, maxwrite: {attrs:?}")));
        };
        for (service, fill) in [(INTEGRITY, 0x5a), (PRIVACY, 0xa5)] {
            let data = vec![fill; write as usize];
            let mut op = vec![WRITE, 0, 0, 0, 0, 0, 0, 2];
            op.extend(packed(&data)?);
            let result = session.on_file(service, &op)?;
            if result.first() != Some(&write) || std::fs::read(root.join("v000/f"))? != data {
                return Err(Error::other(format!("service {service}: short WRITE")));
            }
            let result = session.on_file(service, &[READ, 0, 0, 0, 0, 0, 0, read])?;
            if result.get(1) != Some(&read.min(write)) {
                return Err(Error::other(format!("service {service}: short READ")));
            }
        }
        Ok(())
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}
