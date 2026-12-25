//! One `glidenfs --launcher` as an ordinary user in its cgroup: its stdin is a
//! socket of ours, its stdout is read here. A server is told nothing until it
//! has said `READY`.

use crate::{
    Token,
    config::{Args, Spec},
};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::{
    fs::File,
    io::{self, IoSlice, Read, Write},
    net::TcpListener,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
    process::{Child, ChildStdout, Command, Stdio},
};

/// The listener's backlog: every connection that may come back at once.
const BACKLOG: i32 = 4096;
const MEMORY_BYTES: &str = "1073741824";
const THREADS: &str = "2048";

pub(crate) struct Server {
    pub(crate) generation: u64,
    /// It said a `STOPPED` nobody asked for, or was told to end.
    pub(crate) ending: bool,
    ready: bool,
    child: Child,
    stdin: Option<UnixStream>,
    stdout: ChildStdout,
    buffer: Vec<u8>,
}

/// The launcher's own socket for a volume, listening as long as it lives.
pub(crate) fn listen(address: &str, port: u16) -> io::Result<TcpListener> {
    let listener = TcpListener::bind((address, port))?;
    rustix::net::listen(&listener, BACKLOG)?;
    Ok(listener)
}

impl Server {
    pub(crate) fn start(args: &Args, generation: u64) -> io::Result<Self> {
        let (ours, theirs) = UnixStream::pair()?;
        // The shell joins the cgroup before it gives up root. It joins the
        // leaf the server would move to: after the first server the directory
        // passes its controllers on, and holds no process of its own.
        let join = format!(
            "mkdir -p {dir}/supervisor && echo $$ > {dir}/supervisor/cgroup.procs && exec setpriv --reuid={user} --regid={user} --clear-groups -- \"$@\"",
            dir = args.cgroup.display(),
            user = args.user,
        );
        let log = File::options()
            .create(true)
            .append(true)
            .open(args.state.join("glidenfs.log"))?;
        let mut command = Command::new("sh");
        command
            .args(["-c", &join, "sh"])
            .arg(&args.glidenfs)
            .arg("--cgroup")
            .arg(&args.cgroup)
            .args([MEMORY_BYTES, THREADS, "--launcher", &args.slots.to_string()])
            .args(&args.flags)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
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
            stdin: Some(ours),
            stdout,
            buffer: Vec::new(),
        })
    }

    /// It said `READY` at least once.
    pub(crate) fn served(&self) -> bool {
        self.ready
    }

    pub(crate) fn reading(&self) -> bool {
        self.ready && !self.ending && self.stdin.is_some()
    }

    pub(crate) fn stdout(&self) -> BorrowedFd<'_> {
        self.stdout.as_fd()
    }

    /// Whole lines said since the last time, and whether the server has ended.
    pub(crate) fn lines(&mut self) -> io::Result<(Vec<String>, bool)> {
        let mut chunk = [0; 4096];
        let ended = loop {
            match self.stdout.read(&mut chunk) {
                Ok(0) => break true,
                Ok(n) => self
                    .buffer
                    .extend_from_slice(chunk.get(..n).unwrap_or_default()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        let mut lines = Vec::new();
        while let Some(at) = self.buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=at).collect();
            let line = String::from_utf8_lossy(&line).trim_end().to_owned();
            if line == "READY" {
                self.ready = true;
            }
            lines.push(line);
        }
        if ended {
            self.child.wait()?;
        }
        Ok((lines, ended))
    }

    pub(crate) fn tell(&mut self, line: &str) -> io::Result<()> {
        match &mut self.stdin {
            Some(stdin) => stdin.write_all(format!("{line}\n").as_bytes()),
            None => Ok(()),
        }
    }

    /// End this server: it drains every export and says `STOPPED` of each.
    pub(crate) fn end(&mut self) -> io::Result<()> {
        self.ending = true;
        self.stdin
            .take()
            .map_or(Ok(()), |s| s.shutdown(std::net::Shutdown::Write))
    }

    /// What a thread needs to add one export.
    pub(crate) fn adder(&self, args: &Args) -> io::Result<Adder> {
        let stdin = self.stdin.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Adder {
            stdin: stdin.try_clone()?,
            address: args.address.clone(),
            prepare: args.prepare.clone(),
            cgroup: args.cgroup.clone(),
            claims: args.state.join("claims"),
            user: args.user,
        })
    }
}

pub(crate) struct Adder {
    stdin: UnixStream,
    address: String,
    prepare: PathBuf,
    cgroup: PathBuf,
    claims: PathBuf,
    user: u32,
}

impl Adder {
    /// `LISTEN`, then `glidenfs-prepare --add`, which sends the `ADD`.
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
            &self.stdin,
            &[IoSlice::new(line.as_bytes())],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )?;
        let mut prepare = Command::new(&self.prepare);
        prepare
            .arg("--user")
            .arg(format!("{0}:{0}", self.user))
            .arg("--claims")
            .arg(&self.claims)
            .arg("--cgroup")
            .arg(&self.cgroup)
            .args(["--add", "--export", &self.address, &spec.port.to_string()])
            .arg(&spec.root)
            .arg(&spec.grant)
            .arg(spec.base.to_string())
            .args(&spec.words)
            .stdin(Stdio::from(OwnedFd::from(self.stdin.try_clone()?)));
        if let Some(token) = token {
            prepare.args(["--resume", &token.to_hex()]);
        }
        let out = prepare.output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }
}
