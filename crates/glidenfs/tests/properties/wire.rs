//! A small NFSv4.1 client for the properties: XDR (RFC 4506), RPC record
//! marking and calls (RFC 5531), and just enough of RFC 8881 to set up a
//! session and issue the operations under test.
//!
//! Nothing here is shared with the server's own codec. The server is the
//! public `glidenfs::serve_until` entry point on a loopback port.

#[path = "../wirefx/port.rs"]
mod port;
pub(crate) use port::{free_port, free_ports};
use std::{
    ffi::OsString,
    io::{ErrorKind, Read, Write},
    net::TcpStream,
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Every helper reports a failure as text so a property can fail with it.
pub(crate) type Res<T> = Result<T, String>;

pub(crate) fn fail<T>(why: impl Into<String>) -> Res<T> {
    Err(why.into())
}

/// NFS4ERR codes (RFC 8881 §15.1) and operation numbers (§16.2.1) used here.
pub(crate) mod nfs {
    pub(crate) const OK: u32 = 0;
    pub(crate) const NOENT: u32 = 2;
    pub(crate) const INVAL: u32 = 22;
    pub(crate) const NOSPC: u32 = 28;
    pub(crate) const STALE: u32 = 70;
    pub(crate) const DELAY: u32 = 10008;
    pub(crate) const BADSESSION: u32 = 10052;
    pub(crate) const BAD_STATEID: u32 = 10025;
    pub(crate) const OLD_STATEID: u32 = 10024;
    pub(crate) const DENIED: u32 = 10010;
    pub(crate) const SHARE_DENIED: u32 = 10015;
    pub(crate) const BADSLOT: u32 = 10053;
    pub(crate) const SEQ_MISORDERED: u32 = 10063;
    pub(crate) const REP_TOO_BIG: u32 = 10066;
    pub(crate) const REP_TOO_BIG_TO_CACHE: u32 = 10067;
    pub(crate) const RETRY_UNCACHED_REP: u32 = 10068;
    pub(crate) const SEQ_FALSE_RETRY: u32 = 10076;
    pub(crate) const MINOR_VERS_MISMATCH: u32 = 10021;

    pub(crate) const ACCESS: u32 = 3;
    pub(crate) const CLOSE: u32 = 4;
    pub(crate) const COMMIT: u32 = 5;
    pub(crate) const CREATE: u32 = 6;
    pub(crate) const GETATTR: u32 = 9;
    pub(crate) const GETFH: u32 = 10;
    #[allow(
        dead_code,
        reason = "used by the mkstate binary, which shares this file"
    )]
    pub(crate) const LINK: u32 = 11;
    pub(crate) const LOCK: u32 = 12;
    pub(crate) const READ: u32 = 25;
    pub(crate) const READDIR: u32 = 26;
    pub(crate) const LOCKT: u32 = 13;
    pub(crate) const LOCKU: u32 = 14;
    pub(crate) const LOOKUP: u32 = 15;
    pub(crate) const OPEN: u32 = 18;
    pub(crate) const OPEN_DOWNGRADE: u32 = 21;
    pub(crate) const PUTFH: u32 = 22;
    pub(crate) const PUTROOTFH: u32 = 24;
    pub(crate) const REMOVE: u32 = 28;
    pub(crate) const RENAME: u32 = 29;
    pub(crate) const SAVEFH: u32 = 32;
    pub(crate) const SETATTR: u32 = 34;
    pub(crate) const WRITE: u32 = 38;
    pub(crate) const EXCHANGE_ID: u32 = 42;
    pub(crate) const CREATE_SESSION: u32 = 43;
    pub(crate) const DESTROY_SESSION: u32 = 44;
    pub(crate) const SEQUENCE: u32 = 53;
    pub(crate) const TEST_STATEID: u32 = 55;
    pub(crate) const DESTROY_CLIENT: u32 = 57;
    pub(crate) const RECLAIM_COMPLETE: u32 = 58;
}

// ---------------------------------------------------------------- XDR

/// XDR encoder. Every item is a multiple of four bytes (RFC 4506 §3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Enc(pub(crate) Vec<u8>);

impl Enc {
    pub(crate) fn word(&mut self, x: u32) -> &mut Self {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    pub(crate) fn words(&mut self, xs: &[u32]) -> &mut Self {
        for &x in xs {
            self.word(x);
        }
        self
    }
    pub(crate) fn quad(&mut self, x: u64) -> &mut Self {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    pub(crate) fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }
    /// A length-prefixed opaque, zero padded to a multiple of four.
    pub(crate) fn opaque(&mut self, bytes: &[u8]) -> &mut Self {
        self.word(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(bytes);
        self.0
            .extend(std::iter::repeat_n(0, bytes.len().wrapping_neg() & 3));
        self
    }
    pub(crate) fn append(&mut self, other: &Enc) -> &mut Self {
        self.0.extend_from_slice(&other.0);
        self
    }
    pub(crate) fn stateid(&mut self, id: StateId) -> &mut Self {
        self.word(id.seq).fixed(&id.other)
    }
    /// A `bitmap4`: a counted array of words, bit `n` in word `n / 32`.
    pub(crate) fn bitmap(&mut self, words: &[u32]) -> &mut Self {
        self.word(u32::try_from(words.len()).unwrap_or(u32::MAX))
            .words(words)
    }
}

/// XDR decoder over a borrowed buffer. All failures are values.
pub(crate) struct Dec<'a>(pub(crate) &'a [u8]);

impl<'a> Dec<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| format!("truncated: wanted {n} bytes, have {}", self.0.len()))?;
        self.0 = tail;
        Ok(head)
    }
    pub(crate) fn fixed<const N: usize>(&mut self) -> Res<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| "short fixed field".to_string())
    }
    pub(crate) fn word(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    pub(crate) fn quad(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    pub(crate) fn boolean(&mut self) -> Res<bool> {
        match self.word()? {
            0 => Ok(false),
            1 => Ok(true),
            n => fail(format!("boolean {n}")),
        }
    }
    pub(crate) fn opaque(&mut self, max: usize) -> Res<&'a [u8]> {
        let n = usize::try_from(self.word()?).map_err(|e| e.to_string())?;
        if n > max {
            return fail(format!("opaque of {n} bytes exceeds {max}"));
        }
        let bytes = self.take(n)?;
        if self.take(n.wrapping_neg() & 3)?.iter().any(|b| *b != 0) {
            return fail("nonzero padding");
        }
        Ok(bytes)
    }
    pub(crate) fn bitmap(&mut self) -> Res<Vec<u32>> {
        let n = self.word()?;
        if n > 16 {
            return fail(format!("bitmap of {n} words"));
        }
        (0..n).map(|_| self.word()).collect()
    }
    pub(crate) fn stateid(&mut self) -> Res<StateId> {
        Ok(StateId {
            seq: self.word()?,
            other: self.fixed()?,
        })
    }
    pub(crate) fn end(&self) -> Res<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            fail(format!("{} trailing bytes", self.0.len()))
        }
    }
    /// Read an operation result header and return the operation's status.
    pub(crate) fn op(&mut self, code: u32) -> Res<u32> {
        let got = self.word()?;
        if got != code {
            return fail(format!("expected result of operation {code}, got {got}"));
        }
        self.word()
    }
    /// Like [`Self::op`], but the operation must have succeeded.
    pub(crate) fn ok(&mut self, code: u32) -> Res<()> {
        match self.op(code)? {
            nfs::OK => Ok(()),
            status => fail(format!("operation {code} failed with status {status}")),
        }
    }
}

/// A `stateid4` (RFC 8881 §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StateId {
    pub(crate) seq: u32,
    pub(crate) other: [u8; 12],
}

// ---------------------------------------------------------------- server

static STOP: AtomicBool = AtomicBool::new(false);
static DOWN: Mutex<Option<String>> = Mutex::new(None);
static SERVER: OnceLock<Res<Server>> = OnceLock::new();

struct Server {
    port: u16,
}

fn properties_root() -> PathBuf {
    // One root per process: nextest runs each test in its own process, and a
    // shared path let one process delete the export another was serving.
    durable_base().join(format!("glidenfs-properties-{}", std::process::id()))
}

/// The target directory's scratch space, unless that is memory-backed (a
/// recorder builds under `/dev/shm`), then `/var/tmp`: a server refuses to
/// export a tmpfs with recovery on, and no served volume lives on one, so
/// listing order and cookies are tested on the kind of filesystem that does.
fn durable_base() -> PathBuf {
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    // statfs f_type: tmpfs, ramfs.
    let in_memory = rustix::fs::statfs(&target)
        .is_ok_and(|fs| [0x0102_1994, 0x8584_58f6].contains(&fs.f_type.cast_unsigned()));
    if in_memory {
        PathBuf::from("/var/tmp")
    } else {
        target
    }
}

fn start() -> Res<Server> {
    let root = properties_root();
    if root.exists() {
        std::fs::remove_dir_all(&root).map_err(|e| format!("clear {}: {e}", root.display()))?;
    }
    std::fs::create_dir_all(root.join("v000")).map_err(|e| e.to_string())?;
    let port = free_port().map_err(|e| e.to_string())?;
    let mut args: Vec<OsString> = Vec::new();
    if recovery() {
        recovery_files(&root)?;
        args.push("--recovery".into());
    }
    args.extend([
        "127.0.0.1".into(),
        port.to_string().into(),
        root.into(),
        "127.0.0.1".into(),
    ]);
    std::thread::spawn(move || {
        let ended = glidenfs::serve_until(&args, &STOP);
        if let Ok(mut down) = DOWN.lock() {
            *down = Some(format!("serve_until returned {ended:?}"));
        }
    });
    // The listener binds on the server thread. Wait for it, bounded.
    for _ in 0..400 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(Server { port });
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // Say why: the server's own error (the thread above records it), not a
    // bare timeout.
    let why = DOWN.lock().ok().and_then(|d| d.clone());
    fail(format!(
        "the server never accepted a connection: {}",
        why.as_deref().unwrap_or("no error from serve_until")
    ))
}

/// Set to run the shared server with recovery (`--recovery`), as release
/// deployments do. The concurrency suite runs itself a second time with it.
pub(crate) const RECOVERY: &str = "GNFS_RECOVERY";

pub(crate) fn recovery() -> bool {
    std::env::var_os(RECOVERY).is_some()
}

/// The identity key and epoch file a new volume starts from.
fn recovery_files(root: &std::path::Path) -> Res<()> {
    use std::{io::Read, io::Write, os::unix::fs::OpenOptionsExt};
    let mut key = [0_u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .map_err(|e| e.to_string())?;
    for (file, contents) in [
        (".glidenfs-key", &key[..]),
        (".glidenfs-epoch", b"GNFSNEW1"),
    ] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(file))
            .and_then(|mut f| f.write_all(contents).and_then(|()| f.sync_all()))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn server() -> Res<&'static Server> {
    SERVER.get_or_init(start).as_ref().map_err(Clone::clone)
}

/// The server thread must still be running. A worker panic ends it.
pub(crate) fn server_alive() -> Res<()> {
    server()?;
    match DOWN.lock().map_err(|e| e.to_string())?.as_ref() {
        None => Ok(()),
        Some(why) => fail(format!("the server stopped: {why}")),
    }
}

// ---------------------------------------------------------------- RPC

/// One TCP connection speaking RPC record marking (RFC 5531 §11).
pub(crate) struct Conn {
    stream: TcpStream,
    xid: u32,
    /// The user in the AUTH_SYS credential of every call.
    pub(crate) uid: u32,
}

/// The accepted part of an RPC reply (RFC 5531 §9).
#[derive(Debug)]
pub(crate) struct Rpc {
    pub(crate) accept: u32,
    pub(crate) body: Vec<u8>,
}

/// A decoded COMPOUND4res (RFC 8881 §16.2).
#[derive(Debug, Clone)]
pub(crate) struct Compound {
    pub(crate) status: u32,
    pub(crate) tag: Vec<u8>,
    pub(crate) count: u32,
    pub(crate) results: Vec<u8>,
}

const LAST: u32 = 1 << 31;

/// The fields of an RPC call header that the server dispatches on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    pub(crate) rpcvers: u32,
    pub(crate) prog: u32,
    pub(crate) vers: u32,
    pub(crate) proc_: u32,
}

impl Header {
    /// NFS version 4, procedure `proc_`.
    pub(crate) fn nfs4(proc_: u32) -> Self {
        Self {
            rpcvers: 2,
            prog: 100003,
            vers: 4,
            proc_,
        }
    }
}

/// A complete RPC call record with AUTH_SYS credentials (RFC 5531 §8.2 and Appendix A).
pub(crate) fn call_record_with(xid: u32, header: Header, args: &[u8]) -> Vec<u8> {
    call_record_as(1000, xid, header, args)
}

/// A call record whose AUTH_SYS credential names user `uid`.
pub(crate) fn call_record_as(uid: u32, xid: u32, header: Header, args: &[u8]) -> Vec<u8> {
    let mut cred = Enc::default();
    cred.word(0).opaque(b"props").words(&[uid, uid, 0]);
    let mut call = Enc::default();
    call.words(&[
        xid,
        0,
        header.rpcvers,
        header.prog,
        header.vers,
        header.proc_,
        1,
    ])
    .opaque(&cred.0)
    .words(&[0, 0]);
    call.0.extend_from_slice(args);
    call.0
}

/// A call record with any credential and verifier (RFC 5531 §8.1, §9): each
/// is a flavor and its opaque body.
pub(crate) fn call_record_raw(
    xid: u32,
    header: Header,
    cred: (u32, &[u8]),
    verf: (u32, &[u8]),
    args: &[u8],
) -> Vec<u8> {
    let mut call = Enc::default();
    call.words(&[
        xid,
        0,
        header.rpcvers,
        header.prog,
        header.vers,
        header.proc_,
    ])
    .word(cred.0)
    .opaque(cred.1)
    .word(verf.0)
    .opaque(verf.1);
    call.0.extend_from_slice(args);
    call.0
}

/// A call record for NFS version 4.
pub(crate) fn call_record(xid: u32, proc_: u32, args: &[u8]) -> Vec<u8> {
    call_record_with(xid, Header::nfs4(proc_), args)
}

/// COMPOUND4args with an empty tag and minor version 1.
pub(crate) fn compound_args(ops: &Enc, count: u32) -> Enc {
    let mut args = Enc::default();
    args.opaque(b"").word(1).word(count).append(ops);
    args
}

pub(crate) fn parse_reply(record: &[u8]) -> Res<Rpc> {
    let mut d = Dec(record);
    d.word()?;
    if d.word()? != 1 {
        return fail("not a reply");
    }
    if d.word()? != 0 {
        return fail("call denied");
    }
    d.word()?;
    d.opaque(400)?;
    let accept = d.word()?;
    Ok(Rpc {
        accept,
        body: d.0.to_vec(),
    })
}

pub(crate) fn parse_compound(body: &[u8]) -> Res<Compound> {
    let mut d = Dec(body);
    Ok(Compound {
        status: d.word()?,
        tag: d.opaque(1024)?.to_vec(),
        count: d.word()?,
        results: d.0.to_vec(),
    })
}

impl Conn {
    pub(crate) fn open() -> Res<Self> {
        Self::open_at(server()?.port)
    }

    /// A connection to the listener on `port`: a fixture server of its own.
    pub(crate) fn open_at(port: u16) -> Res<Self> {
        Self::open_from(port, None)
    }

    /// [`Self::open_at`] from the loopback address `source`: another peer to
    /// a server that attests its peers.
    pub(crate) fn open_from(port: u16, source: Option<Ipv4Addr>) -> Res<Self> {
        let stream = match source {
            None => TcpStream::connect(("127.0.0.1", port)),
            Some(source) => connect_bound(port, source),
        };
        let stream = stream.map_err(|e| e.to_string())?;
        let ok = stream
            .set_nodelay(true)
            .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(60))))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(60))));
        ok.map_err(|e| e.to_string())?;
        Ok(Self {
            stream,
            xid: 1,
            uid: 1000,
        })
    }

    pub(crate) fn next_xid(&mut self) -> u32 {
        self.xid = self.xid.wrapping_add(1);
        self.xid
    }

    /// Send one record split into fragments at the given cut points.
    pub(crate) fn send_fragments(&mut self, record: &[u8], cuts: &[usize]) -> Res<()> {
        let mut at = 0;
        let mut out = Vec::new();
        for cut in cuts.iter().copied().chain([record.len()]) {
            let cut = cut.clamp(at, record.len());
            let last = cut == record.len();
            let piece = record.get(at..cut).ok_or("cut out of range")?;
            let len = u32::try_from(piece.len()).map_err(|e| e.to_string())?;
            out.extend_from_slice(&(if last { LAST | len } else { len }).to_be_bytes());
            out.extend_from_slice(piece);
            at = cut;
            if last {
                break;
            }
        }
        self.stream.write_all(&out).map_err(|e| e.to_string())
    }

    /// Send only a record mark that claims a fragment of `len` bytes.
    pub(crate) fn send_mark(&mut self, len: u32) -> Res<()> {
        self.stream
            .write_all(&(LAST | len).to_be_bytes())
            .map_err(|e| e.to_string())
    }

    /// Send `count` empty fragments, none of them the last of its record.
    pub(crate) fn send_empty_fragments(&mut self, count: usize) -> Res<()> {
        self.stream
            .write_all(&vec![0; 4 * count])
            .map_err(|e| e.to_string())
    }

    pub(crate) fn send(&mut self, record: &[u8]) -> Res<()> {
        self.send_fragments(record, &[])
    }

    /// Read one record, joining its fragments. `None` means the server
    /// closed the connection before a record began.
    pub(crate) fn recv(&mut self) -> Res<Option<Vec<u8>>> {
        let mut record = Vec::new();
        loop {
            let mut mark = [0; 4];
            match self.stream.read_exact(&mut mark) {
                Ok(()) => {}
                Err(e) if record.is_empty() && is_closed(&e) => return Ok(None),
                Err(e) => return fail(format!("read record mark: {e}")),
            }
            let mark = u32::from_be_bytes(mark);
            let len = usize::try_from(mark & !LAST).map_err(|e| e.to_string())?;
            let start = record.len();
            record.resize(start + len, 0);
            let tail = record.get_mut(start..).ok_or("fragment offset")?;
            self.stream
                .read_exact(tail)
                .map_err(|e| format!("read fragment: {e}"))?;
            if mark & LAST != 0 {
                return Ok(Some(record));
            }
        }
    }

    /// Call a procedure and return the raw reply record.
    pub(crate) fn rpc_raw(&mut self, proc_: u32, args: &[u8]) -> Res<Vec<u8>> {
        let xid = self.next_xid();
        self.send(&call_record_as(self.uid, xid, Header::nfs4(proc_), args))?;
        let reply = self.recv()?.ok_or("the server closed the connection")?;
        let got = Dec(&reply).word()?;
        if got != xid {
            return fail(format!("reply xid {got}, expected {xid}"));
        }
        Ok(reply)
    }

    /// Run a COMPOUND without SEQUENCE.
    pub(crate) fn compound(&mut self, ops: &Enc, count: u32) -> Res<Compound> {
        let reply = self.rpc_raw(1, &compound_args(ops, count).0)?;
        let rpc = parse_reply(&reply)?;
        if rpc.accept != 0 {
            return fail(format!("RPC accept status {}", rpc.accept));
        }
        parse_compound(&rpc.body)
    }
}

/// How a connection ended while a test drained it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The server closed it (FIN or reset) between records.
    Closed,
    /// Nothing more came and the connection stayed open until the deadline.
    Hung,
    /// The server closed it in the middle of a record.
    Torn,
}

/// What a bounded wait for one record found.
#[derive(Debug)]
pub(crate) enum Heard {
    Record(Vec<u8>),
    Closed,
    Quiet,
}

impl Conn {
    /// One record, or what ended the wait: the server closed the connection
    /// or `within` passed with nothing to read.
    pub(crate) fn hear(&mut self, within: Duration) -> Res<Heard> {
        let until = Instant::now() + within;
        let mut record = Vec::new();
        loop {
            let left = until
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            self.stream
                .set_read_timeout(Some(left))
                .map_err(|e| e.to_string())?;
            let mut mark = [0; 4];
            match self.stream.read_exact(&mut mark) {
                Ok(()) => {}
                Err(e) if is_closed(&e) => return Ok(Heard::Closed),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(Heard::Quiet);
                }
                Err(e) => return fail(format!("read record mark: {e}")),
            }
            let mark = u32::from_be_bytes(mark);
            let len = usize::try_from(mark & !LAST).map_err(|e| e.to_string())?;
            let start = record.len();
            record.resize(start + len, 0);
            let tail = record.get_mut(start..).ok_or("fragment offset")?;
            self.stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .map_err(|e| e.to_string())?;
            self.stream
                .read_exact(tail)
                .map_err(|e| format!("read fragment: {e}"))?;
            if mark & LAST != 0 {
                return Ok(Heard::Record(record));
            }
        }
    }

    /// Give every later read of this connection this long to finish.
    pub(crate) fn deadline(&mut self, within: Duration) -> Res<()> {
        self.stream
            .set_read_timeout(Some(within))
            .map_err(|e| e.to_string())
    }

    /// Write raw bytes. A server that already closed the connection is a
    /// legal answer to a bad record, so a write that finds it closed is `false`.
    pub(crate) fn send_raw(&mut self, bytes: &[u8]) -> bool {
        self.stream.write_all(bytes).is_ok()
    }

    /// Tell the server nothing more will be sent, as a client that ends its
    /// side of the connection does. A truncated record then cannot be
    /// mistaken for one still arriving.
    pub(crate) fn finish_sending(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Write);
    }

    /// Read every reply record until the server closes the connection or
    /// `within` has passed in all.
    pub(crate) fn drain(&mut self, within: Duration) -> (Vec<Vec<u8>>, End) {
        let until = Instant::now() + within;
        let mut records = Vec::new();
        let mut record = Vec::new();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.stream.set_read_timeout(Some(left)).is_err() {
                return (records, End::Hung);
            }
            let mut mark = [0; 4];
            match self.stream.read_exact(&mut mark) {
                Ok(()) => {}
                Err(e) if is_closed(&e) => {
                    let end = if record.is_empty() {
                        End::Closed
                    } else {
                        End::Torn
                    };
                    return (records, end);
                }
                Err(_) => return (records, End::Hung),
            }
            let mark = u32::from_be_bytes(mark);
            let Ok(len) = usize::try_from(mark & !LAST) else {
                return (records, End::Torn);
            };
            // A reply is never near the limit of a session; a claim beyond
            // it is a server that is not speaking record marking.
            if len > (64 << 20) {
                return (records, End::Torn);
            }
            let start = record.len();
            record.resize(start + len, 0);
            let tail = record.get_mut(start..).unwrap_or_default();
            if let Err(e) = self.stream.read_exact(tail) {
                let end = if is_closed(&e) { End::Torn } else { End::Hung };
                return (records, end);
            }
            if mark & LAST != 0 {
                records.push(std::mem::take(&mut record));
            }
        }
    }
}

fn is_closed(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
    )
}

fn connect_bound(port: u16, source: Ipv4Addr) -> std::io::Result<TcpStream> {
    use rustix::net::{AddressFamily, SocketType, bind, connect, socket};
    let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
    bind(&fd, &SocketAddrV4::new(source, 0))?;
    connect(&fd, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    Ok(TcpStream::from(fd))
}

// ---------------------------------------------------------------- client

static NEXT: AtomicU64 = AtomicU64::new(1);

/// The reply to one SEQUENCE-led COMPOUND.
#[derive(Debug, Clone)]
pub(crate) struct Reply {
    /// The whole RPC reply record, XID included.
    pub(crate) raw: Vec<u8>,
    pub(crate) compound: Compound,
    /// The SEQUENCE operation's own status.
    pub(crate) sequence: u32,
    /// Results after the SEQUENCE result, when it succeeded.
    pub(crate) rest: Vec<u8>,
}

impl Reply {
    /// The reply with its XID removed. A retry carries a new XID.
    pub(crate) fn without_xid(&self) -> &[u8] {
        self.raw.get(4..).unwrap_or_default()
    }
}

/// How OPEN names the file.
#[derive(Clone, Copy)]
pub(crate) enum How<'a> {
    Create(&'a [u8]),
    Existing(&'a [u8]),
}

/// An open file the client tracks for cleanup.
#[derive(Clone, Debug)]
pub(crate) struct Open {
    pub(crate) fh: Vec<u8>,
    pub(crate) id: StateId,
}

/// Fore channel reply sizes in bytes, including the RPC header (§18.36).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReplyLimits {
    pub response: u32,
    pub cached: u32,
}

const LIMITS: ReplyLimits = ReplyLimits {
    response: 1 << 20,
    cached: 2128,
};

/// The session id, granted reply limits and slot count of a CREATE_SESSION
/// result that asked for `limits` (RFC 8881 §18.36.2).
fn session_result(reply: &Compound, limits: ReplyLimits) -> Res<([u8; 16], ReplyLimits, u32)> {
    let mut d = Dec(&reply.results);
    d.ok(nfs::CREATE_SESSION)?;
    let session = d.fixed::<16>()?;
    d.word()?;
    d.word()?;
    d.word()?; // fore channel: header pad
    d.word()?; // request size
    let granted_limits = ReplyLimits {
        response: d.word()?,
        cached: d.word()?,
    };
    if granted_limits.response > limits.response || granted_limits.cached > limits.cached {
        return fail("CREATE_SESSION increased a reply limit");
    }
    d.word()?;
    let granted = d.word()?;
    Ok((session, granted_limits, granted))
}

/// CREATE_SESSION for `clientid`, answering EXCHANGE_ID's `first` sequence id
/// (RFC 8881 §18.36).
pub(crate) fn create_session_op(clientid: u64, first: u32, slots: u32, limits: ReplyLimits) -> Enc {
    create_session_for(clientid, first, slots, limits, 0)
}

/// [`create_session_op`] for a client that serves callbacks as RPC program
/// `cb_program` over AUTH_NONE (§18.36.1 `csa_cb_program`, `csa_sec_parms`).
pub(crate) fn create_session_for(
    clientid: u64,
    first: u32,
    slots: u32,
    limits: ReplyLimits,
    cb_program: u32,
) -> Enc {
    let mut ops = Enc::default();
    ops.word(nfs::CREATE_SESSION).quad(clientid).words(&[
        first,
        0,
        0,
        1 << 20,
        limits.response,
        limits.cached,
        16,
        slots,
        0,
        0,
        4096,
        4096,
        0,
        2,
        1,
        0,
        cb_program,
        1,
        0,
    ]);
    ops
}

/// Where and how a client joins a server. The default is the shared server,
/// a fresh identity, RECLAIM_COMPLETE and a private directory; a fixture
/// server (`wirefx`) overrides the port and the export root, repeats an
/// identity across a restart and defers RECLAIM_COMPLETE.
#[derive(Clone, Debug, Default)]
pub(crate) struct Boot {
    /// The listener, when it is not the shared server.
    pub(crate) at: Option<(u16, PathBuf)>,
    /// The loopback address to connect from, when it is not 127.0.0.1.
    pub(crate) source: Option<Ipv4Addr>,
    /// The EXCHANGE_ID verifier; a different one is a new incarnation.
    pub(crate) verifier: Option<u64>,
    /// Leave RECLAIM_COMPLETE and the private directory to the test, as a
    /// client does in a grace period (RFC 8881 §8.4.2.1).
    pub(crate) reclaiming: bool,
    /// The private directory's name, when it is not unique to the client.
    pub(crate) dir_name: Option<String>,
    /// A client that is dropped says nothing to the server and leaves its
    /// directory, as one does when the server restarts or it crashes: no
    /// CLOSE, DESTROY_SESSION or DESTROY_CLIENTID (RFC 8881 §8.4.2.1, a
    /// client that destroys its client ID owes no reclaim).
    pub(crate) abandon: bool,
    /// Serve callbacks as this RPC program, over AUTH_NONE.
    pub(crate) callback: Option<u32>,
    /// The reply limits to ask for, when they are not the default.
    pub(crate) limits: Option<ReplyLimits>,
}

/// One client with one session of `slots` slots and a private directory.
pub(crate) struct Client {
    pub(crate) conns: Vec<Conn>,
    pub(crate) clientid: u64,
    pub(crate) session: [u8; 16],
    pub(crate) limits: ReplyLimits,
    /// The last sequence id each slot accepted.
    pub(crate) seq: Vec<u32>,
    /// A directory this client owns, as a file handle.
    pub(crate) dir: Vec<u8>,
    /// The verifier sent in this client's EXCHANGE_ID.
    pub(crate) exchange_verifier: u64,
    /// The sequence id of this client's next CREATE_SESSION (RFC 8881 §18.36.3).
    next_session: u32,
    /// The sessions [`Self::add_session`] made, which leave with the client.
    extra: Vec<[u8; 16]>,
    name: String,
    pub(crate) abandon: bool,
    opens: Vec<(Vec<u8>, [u8; 12])>,
    /// The listener this client talks to and the export root behind it.
    port: u16,
    root: PathBuf,
    /// When nonzero, every `replay_every`-th [`Client::run`] sends its
    /// request again on the same slot and sequence id and requires the
    /// replay to carry the same status and results (RFC 8881 §2.10.6.1.3).
    pub(crate) replay_every: u32,
    replays: u32,
}

impl Client {
    pub(crate) fn new(slots: u32) -> Res<Self> {
        Self::with_limits(slots, LIMITS)
    }

    pub(crate) fn with_limits(slots: u32, limits: ReplyLimits) -> Res<Self> {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let owner = format!("props-{}-{n}", std::process::id());
        Self::start(slots, owner.as_bytes(), n, limits, &Boot::default())
    }

    /// A client of `owner` that joins as `boot` says.
    #[allow(
        dead_code,
        reason = "used by the wirefx test binary, which shares this file"
    )]
    pub(crate) fn join(slots: u32, owner: &[u8], boot: &Boot) -> Res<Self> {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let limits = boot.limits.unwrap_or(LIMITS);
        Self::start(slots, owner, n, limits, boot)
    }

    /// A client whose `co_ownerid` is exactly `owner` (RFC 8881 §18.35).
    pub(crate) fn with_owner(slots: u32, owner: &[u8]) -> Res<Self> {
        Self::start(
            slots,
            owner,
            NEXT.fetch_add(1, Ordering::Relaxed),
            LIMITS,
            &Boot::default(),
        )
    }

    /// A client of the export served on `port`, whose root is `root`.
    pub(crate) fn on(port: u16, root: PathBuf, slots: u32, owner: &[u8]) -> Res<Self> {
        let boot = Boot {
            at: Some((port, root)),
            ..Boot::default()
        };
        Self::join(slots, owner, &boot)
    }

    fn start(slots: u32, owner: &[u8], n: u64, limits: ReplyLimits, boot: &Boot) -> Res<Self> {
        let (port, root) = match &boot.at {
            Some((port, root)) => (*port, root.clone()),
            None => {
                server_alive()?;
                (server()?.port, properties_root())
            }
        };
        let mut conn = Conn::open_from(port, boot.source)?;
        let verifier = boot.verifier.unwrap_or(n);

        let mut ops = Enc::default();
        ops.word(nfs::EXCHANGE_ID)
            .quad(verifier)
            .opaque(owner)
            .words(&[0, 0, 0]);
        let reply = conn.compound(&ops, 1)?;
        let mut d = Dec(&reply.results);
        d.ok(nfs::EXCHANGE_ID)?;
        let clientid = d.quad()?;
        let first = d.word()?;

        let ops = create_session_for(clientid, first, slots, limits, boot.callback.unwrap_or(0));
        let (session, granted_limits, granted) = session_result(&conn.compound(&ops, 1)?, limits)?;

        let name = boot.dir_name.clone().unwrap_or_else(|| format!("c{n}"));
        let mut client = Self {
            conns: vec![conn],
            clientid,
            session,
            limits: granted_limits,
            seq: vec![0; usize::try_from(granted).map_err(|e| e.to_string())?],
            next_session: first.wrapping_add(1),
            extra: Vec::new(),
            dir: Vec::new(),
            exchange_verifier: verifier,
            abandon: boot.abandon,
            name,
            opens: Vec::new(),
            port,
            root,
            replay_every: 0,
            replays: 0,
        };
        if boot.reclaiming {
            return Ok(client);
        }
        let mut ops = Enc::default();
        ops.words(&[nfs::RECLAIM_COMPLETE, 0]);
        let done = client.run(&ops, 1)?;
        Dec(&done.rest).ok(nfs::RECLAIM_COMPLETE)?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTROOTFH)
            .word(nfs::LOOKUP)
            .opaque(b"v000")
            .word(nfs::CREATE)
            .words(&[2])
            .opaque(client.name.as_bytes())
            .words(&[2, 0, 2, 4, 0o755])
            .word(nfs::GETFH);
        let done = client.run(&ops, 4)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTROOTFH)?;
        d.ok(nfs::LOOKUP)?;
        d.ok(nfs::CREATE)?;
        d.take(20)?;
        d.bitmap()?;
        d.ok(nfs::GETFH)?;
        client.dir = d.opaque(128)?.to_vec();
        Ok(client)
    }

    /// One READDIR of the client's directory without attributes (RFC 8881
    /// §18.23): the names in order, and whether the listing is complete.
    pub(crate) fn list(&mut self) -> Res<(Vec<Vec<u8>>, bool)> {
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&self.dir);
        ops.words(&[nfs::READDIR, 0, 0, 0, 0, 8192, 8192, 0]);
        let done = self.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::READDIR)?;
        d.quad()?;
        let mut names = Vec::new();
        while d.boolean()? {
            d.quad()?;
            names.push(d.opaque(255)?.to_vec());
            d.bitmap()?;
            d.opaque(1 << 16)?;
        }
        Ok((names, d.boolean()?))
    }

    /// The directory this client owns, on the host.
    pub(crate) fn host_dir(&self) -> PathBuf {
        self.root.join("v000").join(&self.name)
    }

    /// CLOSE a file this client opened. Returns the operation's status.
    pub(crate) fn close(&mut self, open: &Open) -> Res<u32> {
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&open.fh);
        ops.words(&[nfs::CLOSE, 0]).stateid(open.id);
        let done = self.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        let status = d.op(nfs::CLOSE)?;
        if status == nfs::OK {
            self.forget(open.id.other);
        }
        Ok(status)
    }

    /// CREATE_SESSION on this client ID, with the next sequence id.
    pub(crate) fn new_session(&mut self) -> Res<()> {
        let wanted = ReplyLimits {
            response: self.limits.response,
            cached: self.limits.cached,
        };
        let ops = create_session_op(self.clientid, self.next_session, self.slots(), wanted);
        let conn = self.conns.first_mut().ok_or("no connection")?;
        let (session, limits, granted) = session_result(&conn.compound(&ops, 1)?, wanted)?;
        self.next_session = self.next_session.wrapping_add(1);
        self.session = session;
        self.limits = limits;
        self.seq = vec![0; usize::try_from(granted).map_err(|e| e.to_string())?];
        Ok(())
    }

    /// End the session and make another for the same client (RFC 8881
    /// §18.37, §18.36): the old session id is then BADSESSION, and the
    /// client's state outlives it (§2.10.3, a session is a connection between
    /// a client and a server, not the client's state).
    pub(crate) fn resession(&mut self) -> Res<()> {
        let mut ops = Enc::default();
        ops.word(nfs::DESTROY_SESSION).fixed(&self.session);
        let conn = self.conns.first_mut().ok_or("no connection")?;
        let reply = conn.compound(&ops, 1)?;
        Dec(&reply.results).ok(nfs::DESTROY_SESSION)?;
        let gone = self.call(0, (1, 0, 0, false), &Enc::default(), 0)?;
        if gone.sequence != nfs::BADSESSION {
            return fail(format!("a destroyed session answered {}", gone.sequence));
        }
        self.new_session()
    }

    /// Another session of this client, left open beside the first: the slots
    /// granted (RFC 8881 §18.36.3: a client may have several sessions), or
    /// `None` when the server has no room for it (§15.1.2.4 NFS4ERR_NOSPC).
    /// The first session stays the client's own.
    pub(crate) fn add_session(&mut self, slots: u32) -> Res<Option<u32>> {
        let wanted = self.limits;
        let ops = create_session_op(self.clientid, self.next_session, slots, wanted);
        let conn = self.conns.first_mut().ok_or("no connection")?;
        let reply = conn.compound(&ops, 1)?;
        // §18.36.4: a refusal uses up the sequence id as a success does.
        self.next_session = self.next_session.wrapping_add(1);
        if Dec(&reply.results).op(nfs::CREATE_SESSION)? == nfs::NOSPC {
            return Ok(None);
        }
        let (session, _, granted) = session_result(&reply, wanted)?;
        self.extra.push(session);
        Ok(Some(granted))
    }

    /// Close the opens, destroy every session and then the client ID (RFC
    /// 8881 §18.37, §18.50). Every step is tried; the first destruction the
    /// server refuses is the error.
    fn depart(&mut self) -> Res<()> {
        for (fh, other) in std::mem::take(&mut self.opens) {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&fh);
            ops.words(&[nfs::CLOSE, 0])
                .stateid(StateId { seq: 0, other });
            let _ = self.run(&ops, 2);
        }
        self.remove_directory();
        let _ = std::fs::remove_dir_all(self.host_dir());
        let conn = self.conns.first_mut().ok_or("no connection")?;
        let mut refused = Ok(());
        for session in std::mem::take(&mut self.extra)
            .into_iter()
            .chain([self.session])
        {
            let mut ops = Enc::default();
            ops.word(nfs::DESTROY_SESSION).fixed(&session);
            let reply = conn.compound(&ops, 1)?;
            refused = refused.and(Dec(&reply.results).ok(nfs::DESTROY_SESSION));
        }
        let mut ops = Enc::default();
        ops.word(nfs::DESTROY_CLIENT).quad(self.clientid);
        let reply = conn.compound(&ops, 1)?;
        refused.and(Dec(&reply.results).ok(nfs::DESTROY_CLIENT))
    }

    /// End this client and require the server to let go of all of it: a
    /// session or client ID left behind holds its room until the lease ends.
    pub(crate) fn leave(mut self) -> Res<()> {
        let left = self.depart();
        self.abandon = true;
        left
    }

    /// The number of slots the server granted.
    pub(crate) fn slots(&self) -> u32 {
        u32::try_from(self.seq.len()).unwrap_or(u32::MAX)
    }

    pub(crate) fn extra_conn(&mut self) -> Res<usize> {
        self.conns.push(Conn::open_at(self.port)?);
        Ok(self.conns.len() - 1)
    }

    /// The SEQUENCE operation (RFC 8881 §18.46).
    pub(crate) fn sequence_op(&self, seqid: u32, slot: u32, highest: u32, cache: bool) -> Enc {
        let mut e = Enc::default();
        e.word(nfs::SEQUENCE)
            .fixed(&self.session)
            .words(&[seqid, slot, highest, u32::from(cache)]);
        e
    }

    /// Send a COMPOUND led by SEQUENCE with explicit slot arguments.
    pub(crate) fn call(
        &mut self,
        conn: usize,
        seq: (u32, u32, u32, bool),
        ops: &Enc,
        count: u32,
    ) -> Res<Reply> {
        let (seqid, slot, highest, cache) = seq;
        let mut all = self.sequence_op(seqid, slot, highest, cache);
        all.append(ops);
        let args = compound_args(&all, count + 1);
        let c = self.conns.get_mut(conn).ok_or("no such connection")?;
        let raw = c.rpc_raw(1, &args.0)?;
        let rpc = parse_reply(&raw)?;
        if rpc.accept != 0 {
            return fail(format!("RPC accept status {}", rpc.accept));
        }
        let compound = parse_compound(&rpc.body)?;
        let mut d = Dec(&compound.results);
        let sequence = d.op(nfs::SEQUENCE)?;
        let rest = if sequence == nfs::OK {
            d.fixed::<16>()?;
            for _ in 0..5 {
                d.word()?;
            }
            if let Some(last) = self
                .seq
                .get_mut(usize::try_from(slot).unwrap_or(usize::MAX))
            {
                *last = seqid;
            }
            d.0.to_vec()
        } else {
            Vec::new()
        };
        Ok(Reply {
            raw,
            compound,
            sequence,
            rest,
        })
    }

    /// Send a COMPOUND on slot 0 with the next sequence id. SEQUENCE must succeed.
    pub(crate) fn run(&mut self, ops: &Enc, count: u32) -> Res<Reply> {
        let next = self.seq.first().copied().unwrap_or(0).wrapping_add(1);
        let mut reply = self.call(0, (next, 0, 0, true), ops, count)?;
        // RFC 8881 §2.10.6.1.2: a refused SEQUENCE leaves the slot unchanged,
        // and DELAY asks for the same request again (§15.1.1.3).
        for _ in 0..1000 {
            if reply.sequence != nfs::DELAY {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            reply = self.call(0, (next, 0, 0, true), ops, count)?;
        }
        if reply.sequence != nfs::OK {
            return fail(format!("SEQUENCE failed with status {}", reply.sequence));
        }
        if self.replay_every != 0 {
            self.replays += 1;
            if self.replays.is_multiple_of(self.replay_every) {
                let again = self.call(0, (next, 0, 0, true), ops, count)?;
                if again.sequence != reply.sequence
                    || again.compound.status != reply.compound.status
                    || again.rest != reply.rest
                {
                    return fail(format!(
                        "the replay of slot 0 sequence {next} differs: status {} then {}, \
                         results {:02x?} then {:02x?}",
                        reply.compound.status, again.compound.status, reply.rest, again.rest
                    ));
                }
            }
        }
        Ok(reply)
    }

    /// OPEN a file in the client's directory (PUTFH, OPEN, GETFH).
    pub(crate) fn open(&mut self, access: u32, deny: u32, owner: &[u8], how: How<'_>) -> Res<Open> {
        match self.try_open(access, deny, owner, how)? {
            Ok(open) => Ok(open),
            Err(status) => fail(format!("OPEN failed with status {status}")),
        }
    }

    /// Like [`Self::open`], but a refusal is the inner `Err(status)`.
    pub(crate) fn try_open(
        &mut self,
        access: u32,
        deny: u32,
        owner: &[u8],
        how: How<'_>,
    ) -> Res<Result<Open, u32>> {
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&self.dir);
        ops.words(&[nfs::OPEN, 0, access, deny]).quad(self.clientid);
        ops.opaque(owner);
        let name = match how {
            How::Create(name) => {
                ops.words(&[1, 0, 2, 0, 2, 4, 0o600]);
                name
            }
            How::Existing(name) => {
                ops.word(0);
                name
            }
        };
        ops.word(0).opaque(name);
        ops.word(nfs::GETFH);
        let done = self.run(&ops, 3)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        let status = d.op(nfs::OPEN)?;
        if status != nfs::OK {
            return Ok(Err(status));
        }
        let id = d.stateid()?;
        d.take(20)?;
        d.word()?;
        d.bitmap()?;
        d.word()?;
        d.ok(nfs::GETFH)?;
        let fh = d.opaque(128)?.to_vec();
        self.opens.retain(|(_, other)| *other != id.other);
        self.opens.push((fh.clone(), id.other));
        Ok(Ok(Open { fh, id }))
    }

    /// Stop tracking an open the property closed itself.
    pub(crate) fn forget(&mut self, other: [u8; 12]) {
        self.opens.retain(|(_, o)| *o != other);
    }
}

impl Client {
    /// Remove the client's directory through the server, as a client does,
    /// so that REMOVE is exercised on what this made. Best effort: whatever this
    /// cannot remove (a directory that is not empty) is left to the host
    /// removal in `drop`, which the server cannot see.
    fn remove_directory(&mut self) {
        for _ in 0..64 {
            let Ok((names, complete)) = self.list() else {
                return;
            };
            for name in &names {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH)
                    .opaque(&self.dir)
                    .word(nfs::REMOVE)
                    .opaque(name);
                let _ = self.run(&ops, 2);
            }
            if complete || names.is_empty() {
                break;
            }
        }
        let mut ops = Enc::default();
        ops.word(nfs::PUTROOTFH).word(nfs::LOOKUP).opaque(b"v000");
        ops.word(nfs::REMOVE).opaque(self.name.as_bytes());
        let _ = self.run(&ops, 3);
    }
}

impl Drop for Client {
    // Best effort: a failing property may leave state the server refuses to
    // drop. The server is shared, so close what we can.
    fn drop(&mut self) {
        if !self.abandon {
            let _ = self.depart();
        }
    }
}

// ---------------------------------------------------------------- farm

/// A server of its own: `exports` exports on `exports` loopback listeners,
/// each its own tenant. Dropping it stops the server and returns the replay
/// budget it reserved (64 MiB per export of the process's 512 MiB, see
/// `session/space.rs`), so a farm that lives for a whole run counts against
/// every other server in the process.
pub(crate) struct Farm {
    pub(crate) exports: Vec<(u16, PathBuf)>,
    stop: &'static AtomicBool,
    thread: Option<std::thread::JoinHandle<std::io::Result<()>>>,
}

impl Farm {
    pub(crate) fn start(test: &str, exports: usize) -> Res<Self> {
        let ports = free_ports(exports).map_err(|e| e.to_string())?;
        let mut served = Vec::new();
        for (side, port) in ports.into_iter().enumerate() {
            let root =
                durable_base().join(format!("glidenfs-{test}-{side}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("v000")).map_err(|e| e.to_string())?;
            served.push((port, root));
        }
        let mut args: Vec<OsString> = Vec::new();
        for (port, root) in &served {
            args.extend([
                "127.0.0.1".into(),
                port.to_string().into(),
                root.clone().into(),
                "127.0.0.1".into(),
            ]);
        }
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let thread = std::thread::spawn(move || glidenfs::serve_until(&args, stop));
        let mut farm = Self {
            exports: served,
            stop,
            thread: Some(thread),
        };
        for (port, _) in &farm.exports {
            let up = (0..400).any(|_| {
                TcpStream::connect(("127.0.0.1", *port)).is_ok() || {
                    std::thread::sleep(Duration::from_millis(25));
                    false
                }
            });
            if !up {
                // Say why: the server's own error, not a bare timeout.
                let why = match farm.thread.take().filter(|t| t.is_finished()) {
                    Some(t) => format!("serve_until returned {:?}", t.join()),
                    None => "no error from serve_until".to_string(),
                };
                return fail(format!("an export never accepted a connection: {why}"));
            }
        }
        Ok(farm)
    }

    /// A client of `export`.
    pub(crate) fn client(&self, export: usize, owner: &str) -> Res<Client> {
        let (port, root) = self.exports.get(export).ok_or("no such export")?;
        Client::on(*port, root.clone(), 4, owner.as_bytes())
    }

    /// The server thread is still serving: a worker that panicked ends it.
    pub(crate) fn alive(&self) -> Res<()> {
        match &self.thread {
            Some(t) if t.is_finished() => fail("serve_until returned while serving"),
            _ => Ok(()),
        }
    }
}

impl Drop for Farm {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
