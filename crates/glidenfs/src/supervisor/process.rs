//! One export's server process, as the supervisor holds it.
use super::cgroup::Cell;
use crate::server::child::FLAG;
use rustix::{
    net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg},
    process::{Pid, Signal, kill_process},
};
use std::{
    ffi::OsString,
    io::{self, IoSlice, Read, Write},
    mem::MaybeUninit,
    net::TcpListener,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
};

/// The longest line a server process writes.
const LINE_MAX: usize = 64;

pub(super) struct Process {
    child: Child,
    /// The child's stdin: its listener, then the controller's lines.
    control: UnixStream,
    output: ChildStdout,
    /// A line not yet ended.
    partial: Vec<u8>,
    /// Its stdout ended: it is exiting.
    pub(super) closed: bool,
    pub(super) ready: bool,
}

impl Process {
    /// Start a server for one export. It gets the listener only once it is
    /// inside its cgroup, so it serves nothing without its limits.
    pub(super) fn spawn(
        args: &[OsString],
        cell: Option<&Cell>,
        listener: &TcpListener,
    ) -> io::Result<Self> {
        let (control, theirs) = UnixStream::pair()?;
        let mut child = Command::new("/proc/self/exe")
            .arg0("glidenfs")
            .arg(FLAG)
            .args(args)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::piped())
            .spawn()?;
        let started = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no pipe from the server process"))
            .and_then(|output| {
                rustix::io::ioctl_fionbio(&output, true)?;
                let given = cell
                    .map_or(Ok(()), |cell| cell.add(child.id()))
                    .and_then(|()| send(&control, listener));
                match given {
                    // It already ended: reaped like any other exit, with its
                    // status, and it never had the listener.
                    Err(e) if already_ended(&e) => Ok(output),
                    given => given.map(|()| output),
                }
            });
        match started {
            Ok(output) => Ok(Self {
                child,
                control,
                output,
                partial: Vec::new(),
                closed: false,
                ready: false,
            }),
            Err(e) => {
                child.kill()?;
                child.wait()?;
                Err(e)
            }
        }
    }

    pub(super) fn output(&self) -> &ChildStdout {
        &self.output
    }

    /// Every complete line written since the last call.
    pub(super) fn lines(&mut self) -> io::Result<Vec<String>> {
        let mut lines = Vec::new();
        let mut buffer = [0; 256];
        while !self.closed {
            let n = match self.output.read(&mut buffer) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            for &byte in buffer.get(..n).unwrap_or_default() {
                if byte == b'\n' {
                    lines.push(String::from_utf8_lossy(&self.partial).into_owned());
                    self.partial.clear();
                } else if self.partial.len() < LINE_MAX {
                    self.partial.push(byte);
                }
            }
        }
        Ok(lines)
    }

    /// Pass a controller line on. A process that cannot take it is exiting.
    pub(super) fn tell(&mut self, line: &str) -> io::Result<()> {
        self.control.write_all(line.as_bytes())
    }

    pub(super) fn signal(&self, signal: Signal) -> io::Result<()> {
        // Not yet reaped, so the number is still this process.
        kill_process(Pid::from_child(&self.child), signal).map_err(Into::into)
    }

    /// The exit status, once the process has one.
    pub(super) fn reap(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
}

impl Drop for Process {
    /// Only an error path drops a live process: end it.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None))
            && let Err(e) = self.child.kill().and_then(|()| self.child.wait().map(drop))
        {
            crate::report::report(format_args!("ending a server process: {e}"));
        }
    }
}

/// The process ended before it could be set up.
fn already_ended(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::BrokenPipe
        || rustix::io::Errno::from_io_error(e) == Some(rustix::io::Errno::SRCH)
}

/// Send one byte carrying the listener.
fn send(control: &UnixStream, listener: &TcpListener) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let fds = [listener.as_fd()];
    if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("no room for the listener"));
    }
    sendmsg(
        control,
        &[IoSlice::new(b"L")],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}
