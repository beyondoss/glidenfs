//! One export's server process, as the supervisor holds it.
use super::{cgroup::Cell, handed::Handed};
use crate::server::child::{FLAG, NO_CELL, OWNED, RESTORED};
use rustix::process::{Pid, Signal, kill_process};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read},
    net::TcpListener,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
};

/// The longest line a process says: `SAVED` and a token.
const LINE_MAX: usize = "SAVED ".len() + 2 * blake3::OUT_LEN;

pub(super) struct Process {
    child: Child,
    /// The child's stdin, which carried its listener; held until it is reaped.
    _control: UnixStream,
    output: ChildStdout,
    /// A line not yet ended.
    partial: Vec<u8>,
    /// Its stdout ended: it is exiting.
    pub(super) closed: bool,
    pub(super) ready: bool,
}

impl Process {
    /// Start a server for one export. It gets the listener only once it is
    /// inside its cgroup, so it serves nothing without its limits. A
    /// `handed` export's process also gets its namespace and mounts.
    /// `restored` has it discard the client records first.
    pub(super) fn spawn(
        args: &[OsString],
        restored: bool,
        cell: Option<&Cell>,
        listener: &TcpListener,
        handed: Option<&Handed>,
    ) -> io::Result<Self> {
        let (control, theirs) = UnixStream::pair()?;
        let mut command = own_program(FLAG);
        if let Some(handed) = handed {
            command
                .arg(OWNED)
                .arg(std::process::id().to_string())
                .arg(&handed.settings)
                .arg(cell_word(cell));
        }
        if restored {
            command.arg(RESTORED);
        }
        let mut child = command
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
                    .and_then(|()| send(&control, listener, handed));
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
                _control: control,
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

fn own_program(flag: &str) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.arg0("glidenfs").arg(flag);
    command
}

/// Send one byte carrying the listener and what was handed over for it.
fn send(control: &UnixStream, listener: &TcpListener, handed: Option<&Handed>) -> io::Result<()> {
    let mut fds = vec![listener.as_fd()];
    if let Some(h) = handed {
        fds.extend([h.namespace.as_fd(), h.tree.as_fd(), h.private.as_fd()]);
        fds.extend(h.lanes.iter().map(AsFd::as_fd));
    }
    crate::handover::send(control, b"L", &fds)
}

fn cell_word(cell: Option<&Cell>) -> &OsStr {
    cell.map_or(OsStr::new(NO_CELL), |cell| cell.path().as_os_str())
}
