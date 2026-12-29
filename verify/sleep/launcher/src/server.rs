//! One glidenfs server, started as root: its stdout says `READY`, after which
//! the launcher connects to its control socket, sends `LISTEN` and `STOP` and
//! reads what it says. `glidenfs add` adds each export. The server ends with
//! SIGTERM, which `setpriv` also has it sent when the launcher dies.

use crate::{
    Token,
    config::{Args, Spec},
};
use rustix::{
    net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg},
    process::{Pid, Signal, kill_process},
};
use std::{
    fs::File,
    io::{self, IoSlice, Read, Write},
    net::TcpListener,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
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
    control: Option<UnixStream>,
    buffer: Vec<u8>,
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
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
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
            buffer: Vec::new(),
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

    /// Whole lines said since the last time, and whether the server has ended.
    pub(crate) fn lines(&mut self) -> io::Result<(Vec<String>, bool)> {
        let mut said = Vec::new();
        // Before the socket: all an ended server said is then there to read.
        let ended = drain(&mut self.stdout, &mut said)?;
        if !self.ready && said.starts_with(b"READY\n") {
            self.ready = true;
            if !ended {
                let control = UnixStream::connect(&self.socket)?;
                control.set_nonblocking(true)?;
                self.control = Some(control);
            }
        }
        // A server that dropped us says nothing more: it is replaced.
        if let Some(control) = &mut self.control
            && drain(control, &mut self.buffer)?
        {
            self.control = None;
            if !ended {
                self.end()?;
            }
        }
        let mut lines = Vec::new();
        while let Some(at) = self.buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=at).collect();
            lines.push(String::from_utf8_lossy(&line).trim_end().to_owned());
        }
        if ended {
            self.child.wait()?;
        }
        Ok((lines, ended))
    }

    pub(crate) fn tell(&mut self, line: &str) -> io::Result<()> {
        match &mut self.control {
            Some(control) => control.write_all(format!("{line}\n").as_bytes()),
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
    control: UnixStream,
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
        let line = format!("LISTEN {} {}\n", self.address, spec.port);
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let fds = [listener.as_fd()];
        if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err(io::Error::other("no room for the descriptor"));
        }
        sendmsg(
            &self.control,
            &[IoSlice::new(line.as_bytes())],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )?;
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
