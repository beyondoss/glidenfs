//! One glidenfs server, started as root: its stdout says `READY`, after which
//! the launcher connects to its control socket, sends `LISTEN` and `STOP` and
//! reads what it says. `glidenfs add` adds each export. The server ends with
//! SIGTERM, which `setpriv` also has it sent when the launcher dies.

use crate::{
    Token,
    config::{Args, Spec},
};
use rustix::{
    net::{
        AddressFamily, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
        SocketAddrUnix, SocketFlags, SocketType, sendmsg,
    },
    process::{Pid, Signal, kill_process},
};
use std::{
    fs::File,
    io::{self, IoSlice, Read},
    net::TcpListener,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};

/// The listener's backlog: every connection that may come back at once.
const BACKLOG: i32 = 4096;

pub(crate) struct Server {
    pub(crate) generation: u64,
    /// It said a `STOPPED` nobody asked for, or was told to end.
    pub(crate) ending: bool,
    ready: bool,
    child: Child,
    stdout: ChildStdout,
    socket: PathBuf,
    control: Option<OwnedFd>,
}

/// The launcher's own socket for a volume, listening as long as it lives.
pub(crate) fn listen(address: &str, port: u16) -> io::Result<TcpListener> {
    let listener = TcpListener::bind((address, port))?;
    rustix::net::listen(&listener, BACKLOG)?;
    Ok(listener)
}

/// Everything there is to read now; whether the other end is closed.
fn drain(from: &mut impl Read, into: &mut Vec<u8>) -> io::Result<bool> {
    let mut chunk = [0; 4096];
    loop {
        match from.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(n) => into.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Every message waiting on the control socket; whether the server closed it.
fn hear(control: &OwnedFd, into: &mut Vec<String>) -> io::Result<bool> {
    // Longer than any message the server says.
    let mut message = [0; 512];
    loop {
        match rustix::net::recv(control, &mut message[..], RecvFlags::DONTWAIT) {
            Ok((0, _)) => return Ok(true),
            Ok((n, _)) => into
                .push(String::from_utf8_lossy(message.get(..n).unwrap_or_default()).into_owned()),
            Err(rustix::io::Errno::AGAIN) => return Ok(false),
            Err(rustix::io::Errno::CONNRESET) => return Ok(true),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// The control socket at `path`.
fn connect(path: &Path) -> io::Result<OwnedFd> {
    let control = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::connect(&control, &SocketAddrUnix::new(path)?)?;
    Ok(control)
}

/// One command, which is one message, with `fds`.
fn send(control: &OwnedFd, command: &str, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("no room for the descriptor"));
    }
    sendmsg(
        control,
        &[IoSlice::new(command.as_bytes())],
        &mut ancillary,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )?;
    Ok(())
}

impl Server {
    pub(crate) fn start(args: &Args, generation: u64) -> io::Result<Self> {
        // A socket of this launcher's own: a server a dead launcher left may
        // still be draining on its own one.
        let socket = args
            .state
            .join(format!("control.{}.{generation}", std::process::id()));
        let log = File::options()
            .create(true)
            .append(true)
            .open(args.state.join("glidenfs.log"))?;
        let mut command = Command::new("setpriv");
        command
            .args(["--pdeathsig", "TERM", "--"])
            .arg(&args.glidenfs)
            .arg("--control")
            .arg(&socket)
            .args(["--ids", &args.ids])
            .args(&args.flags)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(log);
        let mut child = command.spawn()?;
        let stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        rustix::fs::fcntl_setfl(&stdout, rustix::fs::OFlags::NONBLOCK)?;
        Ok(Self {
            generation,
            ending: false,
            ready: false,
            child,
            stdout,
            socket,
            control: None,
        })
    }

    /// It said `READY`.
    pub(crate) fn served(&self) -> bool {
        self.ready
    }

    pub(crate) fn reading(&self) -> bool {
        self.ready && !self.ending && self.control.is_some()
    }

    /// What says something: the server's stdout, and its control socket.
    pub(crate) fn descriptors(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        std::iter::once(self.stdout.as_fd()).chain(self.control.iter().map(AsFd::as_fd))
    }

    /// What was said since the last time, and whether the server has ended.
    pub(crate) fn lines(&mut self) -> io::Result<(Vec<String>, bool)> {
        let mut said = Vec::new();
        // Before the socket: all an ended server said is then there to read.
        let ended = drain(&mut self.stdout, &mut said)?;
        if !self.ready && said.starts_with(b"READY\n") {
            self.ready = true;
            if !ended {
                self.control = Some(connect(&self.socket)?);
            }
        }
        // A server that dropped us says nothing more: it is replaced.
        let mut lines = Vec::new();
        if let Some(control) = &self.control
            && hear(control, &mut lines)?
        {
            self.control = None;
            if !ended {
                self.end()?;
            }
        }
        if ended {
            self.child.wait()?;
        }
        Ok((lines, ended))
    }

    pub(crate) fn tell(&mut self, line: &str) -> io::Result<()> {
        match &self.control {
            Some(control) => send(control, line, &[]),
            None => Ok(()),
        }
    }

    /// End this server: it drains every export and says `STOPPED` of each.
    pub(crate) fn end(&mut self) -> io::Result<()> {
        self.ending = true;
        Ok(kill_process(Pid::from_child(&self.child), Signal::TERM)?)
    }

    /// What a thread needs to add one export.
    pub(crate) fn adder(&self, args: &Args) -> io::Result<Adder> {
        let control = self.control.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Adder {
            control: control.try_clone()?,
            socket: self.socket.clone(),
            address: args.address.clone(),
            glidenfs: args.glidenfs.clone(),
            ids: args.ids.clone(),
        })
    }
}

pub(crate) struct Adder {
    control: OwnedFd,
    socket: PathBuf,
    address: String,
    glidenfs: PathBuf,
    ids: String,
}

impl Adder {
    /// `LISTEN`, then `glidenfs add`, which returns once the server answered.
    pub(crate) fn add(
        &self,
        spec: &Spec,
        listener: &TcpListener,
        token: Option<Token>,
    ) -> io::Result<()> {
        let line = format!("LISTEN {} {}", self.address, spec.port);
        send(&self.control, &line, &[listener.as_fd()])?;
        let mut add = Command::new(&self.glidenfs);
        add.arg("add")
            .arg("--control")
            .arg(&self.socket)
            .args(["--ids", &self.ids, &self.address, &spec.port.to_string()])
            .arg(&spec.root)
            .arg(&spec.grant)
            .stdin(Stdio::null());
        if let Some(token) = token {
            add.arg(format!("resume={}", token.to_hex()));
        }
        let out = add.args(&spec.words).output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }
}
