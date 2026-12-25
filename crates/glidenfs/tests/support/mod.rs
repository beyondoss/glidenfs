//! A raw RPCSEC_GSS client over TCP for the Kerberos attack tests. Shared by
//! `krb5_sources.rs` and `krb5_isolation.rs`; needs the realm of
//! `verify/kerberos.sh`.
#![allow(dead_code)]

#[path = "../wirefx/port.rs"]
mod port;
use libgssapi::{
    context::{ClientCtx, CtxFlags, SecurityContext},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
};
pub(crate) use port::free_port;
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Error, Read, Result, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";
pub const PRINCIPAL: &str = "alice@GLIDENFS.TEST";
/// A second grant member, for tests that need two principals.
pub const BOTH: &str = "alice@GLIDENFS.TEST,bob@GLIDENFS.TEST";
/// RFC 2203 section 5: the flavor, the INIT and DATA procedures, integrity.
pub const GSS: u32 = 6;
pub const INIT: u32 = 1;
pub const DATA: u32 = 0;
pub const INTEGRITY: u32 = 2;
pub const PRIVACY: u32 = 3;
/// RFC 8881 §15.1.10.4: a COMPOUND that needs a session and names none.
pub const OP_NOT_IN_SESSION: u32 = 10071;
pub static STOP: AtomicBool = AtomicBool::new(false);
/// The longest a test waits for one line from a [`Controlled`] server.
pub const LINE_WAIT: Duration = Duration::from_secs(30);

/// The tests of one binary share [`STOP`] and one loopback block: they take
/// turns, and each starts with the flag clear.
pub fn serial() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    STOP.store(false, Ordering::Release);
    turn
}

/// A connection to `127.0.0.1:port` made from the loopback address `source`
/// (the whole 127.0.0.0/8 block is local), so one test can be several
/// peers. `receive_buffer` shrinks the client's receive buffer before it
/// connects, so a peer that never reads backs the server up quickly.
pub fn connect_from(
    port: u16,
    source: Ipv4Addr,
    receive_buffer: Option<usize>,
) -> Result<TcpStream> {
    use rustix::net::{AddressFamily, SocketType, bind, connect, socket, sockopt};
    let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
    if let Some(size) = receive_buffer {
        sockopt::set_socket_recv_buffer_size(&fd, size)?;
    }
    bind(&fd, &SocketAddrV4::new(source, 0))?;
    connect(&fd, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    Ok(TcpStream::from(fd))
}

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

/// RFC 8881 section 16.2: procedure 1 of program 100003 version 4.
pub const COMPOUND: u32 = 1;

pub fn call_header(xid: u32, cred: &[u8]) -> Result<Vec<u8>> {
    procedure_header(xid, 0, cred)
}

/// The call header of procedure `procedure`, up to and including the credential.
pub fn procedure_header(xid: u32, procedure: u32, cred: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    words(&mut out, &[xid, 0, 2, 100_003, 4, procedure, GSS]);
    opaque(&mut out, cred)?;
    Ok(out)
}

impl Signed {
    pub fn connect(port: u16) -> Result<Self> {
        Self::connect_from(port, Ipv4Addr::LOCALHOST)
    }

    /// As [`Self::connect`], from the loopback address `source`.
    pub fn connect_from(port: u16, source: Ipv4Addr) -> Result<Self> {
        Self::connect_with(port, source, None)
    }

    /// As [`Self::connect`] with a receive buffer of `receive_buffer` bytes,
    /// so a client that stops reading backs the server's sends up quickly.
    pub fn connect_throttled(port: u16, receive_buffer: usize) -> Result<Self> {
        Self::connect_with(port, Ipv4Addr::LOCALHOST, Some(receive_buffer))
    }

    fn connect_with(port: u16, source: Ipv4Addr, receive_buffer: Option<usize>) -> Result<Self> {
        let want = CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_INTEG_FLAG;
        Self::connect_asking(port, source, receive_buffer, want)
    }

    /// A context that asks for `want`. Without mutual authentication the
    /// client is complete after its first token, and RFC 2203 §5.2.3.1 has
    /// the server answer GSS_S_COMPLETE with an empty token, which the client
    /// does not feed back (§5.2.3.1.1). Either way the verifier over the
    /// sequence window (§5.2.3.1) is checked: it is what authenticates the
    /// server.
    pub fn connect_asking(
        port: u16,
        source: Ipv4Addr,
        receive_buffer: Option<usize>,
        want: CtxFlags,
    ) -> Result<Self> {
        let mut stream = connect_from(port, source, receive_buffer)?;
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
        opaque(&mut cred, &[])?;
        let mut init = call_header(1, &cred)?;
        words(&mut init, &[0, 0]);
        opaque(&mut init, &token)?;
        send(&mut stream, &init)?;
        let bytes = record(&mut stream)?;
        let mut reply = Reply(&bytes);
        let head = [reply.word()?, reply.word()?, reply.word()?, reply.word()?];
        let verifier = reply.opaque()?;
        if head != [1, 1, 0, GSS] || reply.word()? != 0 {
            return Err(Error::other(format!("INIT refused: {head:?}")));
        }
        let handle = reply.opaque()?.to_vec();
        if reply.word()? != 0 {
            return Err(Error::other("INIT not complete"));
        }
        reply.word()?;
        let window = reply.word()?;
        let response = reply.opaque()?;
        let mutual = want.contains(CtxFlags::GSS_C_MUTUAL_FLAG);
        if response.is_empty() == mutual {
            return Err(Error::other(format!("a token of {} bytes", response.len())));
        }
        if mutual
            && ctx
                .step(Some(response), None)
                .map_err(Error::other)?
                .is_some()
        {
            return Err(Error::other("context not complete"));
        }
        ctx.verify_mic(&window.to_be_bytes(), verifier)
            .map_err(Error::other)?;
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

    /// A COMPOUND of the single operation `op` with the argument words `args`,
    /// under integrity (RFC 2203 section 5.3.3.4.2), as call `seq`. Returns the
    /// operation's status and the words of its result after the status.
    pub fn compound_one(&mut self, seq: u32, op: u32, args: &[u32]) -> Result<(u32, Vec<u32>)> {
        let mut cred = Vec::new();
        words(&mut cred, &[1, DATA, seq, INTEGRITY]);
        opaque(&mut cred, &self.handle)?;
        let mut call = procedure_header(seq, COMPOUND, &cred)?;
        let mic = self.ctx.get_mic(&call).map_err(Error::other)?;
        words(&mut call, &[GSS]);
        opaque(&mut call, &mic)?;
        // databody_integ: the sequence number, then COMPOUND4args with an
        // empty tag, minor version 1 and one operation.
        let mut body = Vec::new();
        words(&mut body, &[seq, 0, 1, 1, op]);
        words(&mut body, args);
        opaque(&mut call, &body)?;
        let tag = self.ctx.get_mic(&body).map_err(Error::other)?;
        opaque(&mut call, &tag)?;
        send(&mut self.stream, &call)?;
        let bytes = record(&mut self.stream)?;
        let mut reply = Reply(&bytes);
        reply.accepted(seq)?;
        let mut data = Reply(reply.opaque()?);
        // seq_num, COMPOUND4res: status, empty tag, one result: op, status.
        let head = [
            data.word()?,
            data.word()?,
            data.word()?,
            data.word()?,
            data.word()?,
        ];
        let [_, _, 0, 1, answered] = head else {
            return Err(Error::other(format!("unexpected reply {head:?}")));
        };
        if answered != op {
            return Err(Error::other(format!("answered {answered} for {op}")));
        }
        let status = data.word()?;
        let mut rest = Vec::new();
        while let Ok(word) = data.word() {
            rest.push(word);
        }
        Ok((status, rest))
    }

    /// A COMPOUND of the operations `ops` (their words, `count` of them) under
    /// integrity, as call `seq`. Returns the COMPOUND status and the words of
    /// the result array: its length, then each result's opcode and status.
    pub fn compound_ops(&mut self, seq: u32, count: u32, ops: &[u32]) -> Result<(u32, Vec<u32>)> {
        self.compound_as(INTEGRITY, seq, count, ops)
    }

    /// As [`Self::compound_ops`] under `service`: integrity (RFC 2203 section
    /// 5.3.2.2) or privacy (section 5.3.2.3).
    pub fn compound_as(
        &mut self,
        service: u32,
        seq: u32,
        count: u32,
        ops: &[u32],
    ) -> Result<(u32, Vec<u32>)> {
        let mut cred = Vec::new();
        words(&mut cred, &[1, DATA, seq, service]);
        opaque(&mut cred, &self.handle)?;
        let mut call = procedure_header(seq, COMPOUND, &cred)?;
        let mic = self.ctx.get_mic(&call).map_err(Error::other)?;
        words(&mut call, &[GSS]);
        opaque(&mut call, &mic)?;
        let mut body = Vec::new();
        words(&mut body, &[seq, 0, 1, count]);
        words(&mut body, ops);
        if service == PRIVACY {
            let sealed = self.ctx.wrap(true, &body).map_err(Error::other)?;
            opaque(&mut call, &sealed)?;
        } else {
            opaque(&mut call, &body)?;
            let tag = self.ctx.get_mic(&body).map_err(Error::other)?;
            opaque(&mut call, &tag)?;
        }
        send(&mut self.stream, &call)?;
        let bytes = record(&mut self.stream)?;
        let mut reply = Reply(&bytes);
        reply.accepted(seq)?;
        let first = reply.opaque()?;
        let plain = if service == PRIVACY {
            self.ctx.unwrap(first).map_err(Error::other)?.to_vec()
        } else {
            first.to_vec()
        };
        let mut data = Reply(&plain);
        // seq_num, then COMPOUND4res: status, empty tag.
        let (answered, status, _) = (data.word()?, data.word()?, data.word()?);
        if answered != seq {
            return Err(Error::other(format!("reply {answered} to call {seq}")));
        }
        let mut rest = Vec::new();
        while let Ok(word) = data.word() {
            rest.push(word);
        }
        Ok((status, rest))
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
    start_granting(name, ports, PRINCIPAL)
}

/// As [`start`], granting the comma-separated `principals`.
pub fn start_granting(
    name: &str,
    ports: &[u16],
    principals: &str,
) -> Result<std::thread::JoinHandle<Result<()>>> {
    let mut args: Vec<OsString> = vec!["--krb5i".into(), SERVICE.into()];
    for (n, port) in ports.iter().enumerate() {
        let root = fresh_root(&format!("{name}-{n}"))?;
        args.extend([
            "127.0.0.1".into(),
            port.to_string().into(),
            root.into_os_string(),
            principals.into(),
        ]);
    }
    Ok(std::thread::spawn(move || {
        glidenfs::serve_until(&args, &STOP)
    }))
}

/// An empty export root with its `v000` directory.
pub fn fresh_root(name: &str) -> Result<PathBuf> {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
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

/// A server process whose controller pipe the test holds.
pub struct Controlled {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Controlled {
    /// One export per port, each on its own fresh root, all granting alice.
    pub fn start(ports: &[u16]) -> Result<Self> {
        let mut roots = Vec::new();
        for (n, port) in ports.iter().enumerate() {
            roots.push((*port, fresh_root(&format!("krb5-revoke-{n}"))?));
        }
        Self::start_on(&roots)
    }

    /// The server on existing roots. An `Err` means it never said READY.
    pub fn start_on(roots: &[(u16, PathBuf)]) -> Result<Self> {
        Self::start_with(&[], roots)
    }

    /// As [`Self::start_on`], with `flags` between the service and the
    /// controller flag.
    pub fn start_with(flags: &[&str], roots: &[(u16, PathBuf)]) -> Result<Self> {
        Self::start_env(&[], flags, roots)
    }

    /// As [`Self::start_with`], with the environment variables `env` set.
    pub fn start_env(
        env: &[(&str, &str)],
        flags: &[&str],
        roots: &[(u16, PathBuf)],
    ) -> Result<Self> {
        let mut server = Self::spawn(env, flags, roots)?;
        // On failure `server` drops here, which kills and reaps the child.
        server.expect("READY")?;
        Ok(server)
    }

    /// A launcher's server with recovery and no export yet: `ADD` and `STOP`
    /// go down the pipe.
    pub fn launcher() -> Result<Self> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command.args(["--launcher", "1", "--recovery", "--krb5i", SERVICE]);
        command.arg("--control-stdin");
        let mut server = Self::piped(command)?;
        server.expect("READY")?;
        Ok(server)
    }

    /// As [`Self::start_on`] without waiting for `READY`, for a server whose
    /// first lines name exports that are down.
    pub fn spawn_on(roots: &[(u16, PathBuf)]) -> Result<Self> {
        Self::spawn(&[], &[], roots)
    }

    fn spawn(env: &[(&str, &str)], flags: &[&str], roots: &[(u16, PathBuf)]) -> Result<Self> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command.envs(env.iter().copied());
        command.args(["--krb5i", SERVICE]).args(flags);
        command.arg("--control-stdin");
        for (port, root) in roots {
            command.arg("127.0.0.1").arg(port.to_string());
            command.arg(root).arg(PRINCIPAL);
        }
        Self::piped(command)
    }

    fn piped(mut command: Command) -> Result<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| Error::other("stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| Error::other("stdout"))?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
        })
    }

    pub fn expect(&mut self, line: &str) -> Result<()> {
        let got = self.line()?;
        if got == line {
            Ok(())
        } else {
            Err(Error::other(format!("expected {line:?}, got {got:?}")))
        }
    }

    /// The next line the server printed, without its newline; empty at EOF.
    /// A server that stays silent fails the test after [`LINE_WAIT`] instead
    /// of hanging it: a controller or revocation path that stops answering
    /// is a failure, never a wait for the test runner's timeout.
    pub fn line(&mut self) -> Result<String> {
        self.line_within(LINE_WAIT)?
            .ok_or_else(|| Error::other(format!("the server printed no line within {LINE_WAIT:?}")))
    }

    fn read_line(&mut self) -> Result<String> {
        let mut got = String::new();
        self.stdout.read_line(&mut got)?;
        Ok(got.trim_end().to_owned())
    }

    /// The next line the server printed, or `None` when it prints nothing
    /// within `wait`.
    pub fn line_within(&mut self, wait: Duration) -> Result<Option<String>> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        if self.stdout.buffer().is_empty() {
            let mut fds = [PollFd::new(self.stdout.get_ref(), PollFlags::IN)];
            let timeout = Timespec {
                tv_sec: i64::try_from(wait.as_secs()).map_err(Error::other)?,
                tv_nsec: i64::from(wait.subsec_nanos()),
            };
            if poll(&mut fds, Some(&timeout))? == 0 {
                return Ok(None);
            }
        }
        self.read_line().map(Some)
    }

    /// Send one raw controller line.
    pub fn send_line(&mut self, line: &str) -> Result<()> {
        self.send_raw(&format!("{line}\n"))
    }

    /// Send bytes exactly as given, with no newline added.
    pub fn send_raw(&mut self, bytes: &str) -> Result<()> {
        let pipe = self
            .stdin
            .as_mut()
            .ok_or_else(|| Error::other("pipe closed"))?;
        pipe.write_all(bytes.as_bytes())?;
        pipe.flush()
    }

    /// End the controller's side of the pipe.
    pub fn close_pipe(&mut self) {
        self.stdin = None;
    }

    pub fn revoke(&mut self, port: u16) -> Result<()> {
        self.send_line(&format!("REVOKE {port}"))?;
        self.expect(&format!("REVOKED {port}"))
    }

    /// Whether the process has ended, within `wait`.
    pub fn exited_within(&mut self, wait: Duration) -> Result<bool> {
        let end = Instant::now() + wait;
        while Instant::now() < end {
            if self.child.try_wait()?.is_some() {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(false)
    }
}

impl Drop for Controlled {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A mount made with `sudo -n mount`, removed on drop.
pub struct Mounted(PathBuf);

impl Mounted {
    /// A tmpfs at `at`, owned by the caller.
    pub fn tmpfs(at: &std::path::Path) -> Result<Self> {
        let owner = format!(
            "uid={},gid={},mode=755",
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw()
        );
        Self::mount(&["-t", "tmpfs", "-o", &owner, "tmpfs"], at)
    }

    /// `source` bind-mounted at `at`.
    pub fn bind(source: &std::path::Path, at: &std::path::Path) -> Result<Self> {
        Self::mount(&["--bind", &source.to_string_lossy()], at)
    }

    fn mount(args: &[&str], at: &std::path::Path) -> Result<Self> {
        let status = Command::new("sudo")
            .args(["-n", "mount"])
            .args(args)
            .arg(at)
            .status()?;
        if !status.success() {
            return Err(Error::other(format!("mount {args:?} {at:?}")));
        }
        Ok(Self(at.to_owned()))
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(&self.0)
            .status();
    }
}
