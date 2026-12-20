//! Connection admission on a Kerberos listener over real TCP and a real
//! RPCSEC_GSS client (verify/isolation-design.md M4). One source address may
//! hold [`CONNECTIONS_PER_SOURCE`] connections, so Linux `nconnect` stays
//! legal and one address cannot take the listener. Run under
//! `verify/kerberos.sh`; without the realm the listener never starts and the
//! test fails.
#![cfg(feature = "krb5i")]

use glidenfs_kernels::admission::CONNECTIONS_PER_SOURCE;
use libgssapi::{
    context::{ClientCtx, CtxFlags, SecurityContext},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
};
use std::{
    ffi::OsString,
    io::{Error, Read, Result, Write},
    net::TcpStream,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";
const PRINCIPAL: &str = "alice@GLIDENFS.TEST";
/// RFC 2203 section 5: the flavor, the INIT and DATA procedures, integrity.
const GSS: u32 = 6;
const INIT: u32 = 1;
const DATA: u32 = 0;
const INTEGRITY: u32 = 2;
static STOP: AtomicBool = AtomicBool::new(false);

fn words(out: &mut Vec<u8>, w: &[u32]) {
    for w in w {
        out.extend_from_slice(&w.to_be_bytes());
    }
}

fn opaque(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    words(out, &[u32::try_from(bytes.len()).map_err(Error::other)?]);
    out.extend_from_slice(bytes);
    out.resize(out.len() + (bytes.len().wrapping_neg() & 3), 0);
    Ok(())
}

fn send(stream: &mut TcpStream, record: &[u8]) -> Result<()> {
    let len = u32::try_from(record.len()).map_err(Error::other)?;
    stream.write_all(&(0x8000_0000 | len).to_be_bytes())?;
    stream.write_all(record)
}

/// One reply record. EOF or a reset (a refused connection) is an error.
fn record(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    let mut body = vec![0; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// Reads XDR words and opaques from a reply.
struct Reply<'a>(&'a [u8]);

impl<'a> Reply<'a> {
    fn word(&mut self) -> Result<u32> {
        let (head, rest) = self
            .0
            .split_first_chunk::<4>()
            .ok_or_else(|| Error::other("short reply"))?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*head))
    }
    fn opaque(&mut self) -> Result<&'a [u8]> {
        let len = self.word()? as usize;
        let padded = len + (len.wrapping_neg() & 3);
        let (bytes, rest) = self
            .0
            .split_at_checked(padded)
            .ok_or_else(|| Error::other("short opaque"))?;
        self.0 = rest;
        bytes.get(..len).ok_or_else(|| Error::other("short opaque"))
    }
    /// An accepted, successful RPC reply to `xid`; leaves the results.
    fn accepted(&mut self, xid: u32) -> Result<()> {
        let head = [self.word()?, self.word()?, self.word()?, self.word()?];
        self.opaque()?;
        let stat = self.word()?;
        if head[..3] != [xid, 1, 0] || stat != 0 {
            return Err(Error::other(format!("rejected {head:?} stat {stat}")));
        }
        Ok(())
    }
}

/// An RPCSEC_GSS client over one TCP connection, established by INIT and
/// proven by a signed NULL (the first valid RPC, which ends pre-authentication).
struct Signed {
    stream: TcpStream,
    ctx: ClientCtx,
    handle: Vec<u8>,
}

fn call_header(xid: u32, cred: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    words(&mut out, &[xid, 0, 2, 100_003, 4, 0, GSS]);
    opaque(&mut out, cred)?;
    Ok(out)
}

impl Signed {
    fn connect(port: u16) -> Result<Self> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let target =
            Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(Error::other)?;
        let want = CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_INTEG_FLAG;
        let mut ctx = ClientCtx::new(None, target, want, Some(GSS_MECH_KRB5));
        let token = ctx
            .step(None, None)
            .map_err(Error::other)?
            .ok_or_else(|| Error::other("no INIT token"))?;
        let mut cred = Vec::new();
        words(&mut cred, &[1, INIT, 0, 1]);
        opaque(&mut cred, &[])?;
        let mut init = call_header(1, &cred)?;
        words(&mut init, &[0, 0]);
        opaque(&mut init, &token)?;
        send(&mut stream, &init)?;
        let bytes = record(&mut stream)?;
        let mut reply = Reply(&bytes);
        reply.accepted(1)?;
        let handle = reply.opaque()?.to_vec();
        if reply.word()? != 0 {
            return Err(Error::other("INIT not complete"));
        }
        reply.word()?;
        reply.word()?;
        let response = reply.opaque()?;
        if ctx
            .step(Some(response), None)
            .map_err(Error::other)?
            .is_some()
        {
            return Err(Error::other("context not complete"));
        }
        let mut client = Self {
            stream,
            ctx,
            handle,
        };
        client.null(2)?;
        Ok(client)
    }

    /// A signed NULL with integrity protection: the first valid RPC.
    fn null(&mut self, seq: u32) -> Result<()> {
        let mut cred = Vec::new();
        words(&mut cred, &[1, DATA, seq, INTEGRITY]);
        opaque(&mut cred, &self.handle)?;
        let mut call = call_header(seq, &cred)?;
        let mic = self.ctx.get_mic(&call).map_err(Error::other)?;
        words(&mut call, &[GSS]);
        opaque(&mut call, &mic)?;
        let body = seq.to_be_bytes();
        opaque(&mut call, &body)?;
        let tag = self.ctx.get_mic(&body).map_err(Error::other)?;
        opaque(&mut call, &tag)?;
        send(&mut self.stream, &call)?;
        let bytes = record(&mut self.stream)?;
        Reply(&bytes).accepted(seq)
    }
}

fn start(name: &str, port: u16) -> Result<std::thread::JoinHandle<Result<()>>> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    let args: Vec<OsString> = [
        "--krb5i",
        SERVICE,
        "127.0.0.1",
        &port.to_string(),
        root.to_str().ok_or_else(|| Error::other("root"))?,
        PRINCIPAL,
    ]
    .iter()
    .map(OsString::from)
    .collect();
    Ok(std::thread::spawn(move || {
        glidenfs::serve_until(&args, &STOP)
    }))
}

/// Until `deadline`, the first connection that gets through.
fn eventually(port: u16, deadline: Duration) -> Result<Signed> {
    let end = Instant::now() + deadline;
    loop {
        match Signed::connect(port) {
            Ok(client) => return Ok(client),
            Err(e) if Instant::now() >= end => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// T2.4 (M4): 32 authenticated connections from one address are served; the
/// 33rd gets no reply; closing one frees its place (liveness).
#[test]
fn a_kerberos_listener_caps_one_source_address() -> Result<()> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let server = start("krb5-sources", port)?;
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
