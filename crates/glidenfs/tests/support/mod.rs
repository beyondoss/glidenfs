//! A raw RPCSEC_GSS client over TCP for the Kerberos attack tests. Shared by
//! `krb5_sources.rs` and `krb5_isolation.rs`; needs the realm of
//! `verify/kerberos.sh`.
#![allow(dead_code)]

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
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

pub const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";
pub const PRINCIPAL: &str = "alice@GLIDENFS.TEST";
/// RFC 2203 section 5: the flavor, the INIT and DATA procedures, integrity.
pub const GSS: u32 = 6;
pub const INIT: u32 = 1;
pub const DATA: u32 = 0;
pub const INTEGRITY: u32 = 2;
pub static STOP: AtomicBool = AtomicBool::new(false);

pub fn words(out: &mut Vec<u8>, w: &[u32]) {
    for w in w {
        out.extend_from_slice(&w.to_be_bytes());
    }
}

pub fn opaque(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    words(out, &[u32::try_from(bytes.len()).map_err(Error::other)?]);
    out.extend_from_slice(bytes);
    out.resize(out.len() + (bytes.len().wrapping_neg() & 3), 0);
    Ok(())
}

pub fn send(stream: &mut TcpStream, record: &[u8]) -> Result<()> {
    let len = u32::try_from(record.len()).map_err(Error::other)?;
    stream.write_all(&(0x8000_0000 | len).to_be_bytes())?;
    stream.write_all(record)
}

/// One reply record. EOF or a reset (a refused connection) is an error.
pub fn record(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    let mut body = vec![0; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// Reads XDR words and opaques from a reply.
pub struct Reply<'a>(pub &'a [u8]);

impl<'a> Reply<'a> {
    pub fn word(&mut self) -> Result<u32> {
        let (head, rest) = self
            .0
            .split_first_chunk::<4>()
            .ok_or_else(|| Error::other("short reply"))?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*head))
    }
    pub fn opaque(&mut self) -> Result<&'a [u8]> {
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
    pub fn accepted(&mut self, xid: u32) -> Result<()> {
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
pub struct Signed {
    pub stream: TcpStream,
    pub ctx: ClientCtx,
    pub handle: Vec<u8>,
}

pub fn call_header(xid: u32, cred: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    words(&mut out, &[xid, 0, 2, 100_003, 4, 0, GSS]);
    opaque(&mut out, cred)?;
    Ok(out)
}

impl Signed {
    pub fn connect(port: u16) -> Result<Self> {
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

    /// The bytes of a signed NULL with integrity protection under `handle`.
    pub fn null_call(ctx: &mut ClientCtx, handle: &[u8], seq: u32) -> Result<Vec<u8>> {
        let mut cred = Vec::new();
        words(&mut cred, &[1, DATA, seq, INTEGRITY]);
        opaque(&mut cred, handle)?;
        let mut call = call_header(seq, &cred)?;
        let mic = ctx.get_mic(&call).map_err(Error::other)?;
        words(&mut call, &[GSS]);
        opaque(&mut call, &mic)?;
        let body = seq.to_be_bytes();
        opaque(&mut call, &body)?;
        let tag = ctx.get_mic(&body).map_err(Error::other)?;
        opaque(&mut call, &tag)?;
        Ok(call)
    }

    /// Send a signed NULL without waiting for its reply (pipelining).
    pub fn send_null(&mut self, seq: u32) -> Result<()> {
        let call = Self::null_call(&mut self.ctx, &self.handle, seq)?;
        send(&mut self.stream, &call)
    }

    /// The reply to the signed NULL `seq`: Ok when accepted.
    pub fn read_null(&mut self, seq: u32) -> Result<()> {
        let bytes = record(&mut self.stream)?;
        Reply(&bytes).accepted(seq)
    }

    /// A signed NULL with integrity protection: the first valid RPC.
    pub fn null(&mut self, seq: u32) -> Result<()> {
        self.send_null(seq)?;
        self.read_null(seq)
    }
}

/// One Kerberos listener per port, every one granting alice, each on its own
/// fresh root. The server runs until [`STOP`].
pub fn start(name: &str, ports: &[u16]) -> Result<std::thread::JoinHandle<Result<()>>> {
    let mut args: Vec<OsString> = vec!["--krb5i".into(), SERVICE.into()];
    for (n, port) in ports.iter().enumerate() {
        let root = fresh_root(&format!("{name}-{n}"))?;
        args.extend([
            "127.0.0.1".into(),
            port.to_string().into(),
            root.into_os_string(),
            PRINCIPAL.into(),
        ]);
    }
    Ok(std::thread::spawn(move || {
        glidenfs::serve_until(&args, &STOP)
    }))
}

/// An empty export root with its `v000` directory.
pub fn fresh_root(name: &str) -> Result<PathBuf> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

pub fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port())
}

/// Until `deadline`, the first connection that gets through.
pub fn eventually(port: u16, deadline: Duration) -> Result<Signed> {
    let end = Instant::now() + deadline;
    loop {
        match Signed::connect(port) {
            Ok(client) => return Ok(client),
            Err(e) if Instant::now() >= end => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

