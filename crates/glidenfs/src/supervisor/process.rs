//! One export's server process, as the supervisor holds it.
use super::{cgroup::Cell, handed::Handed};
use crate::server::child::{FLAG, NO_CELL, OWNED, PERSIST_FLAG, RESTORED};
use rustix::process::{Pid, Signal, kill_process};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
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
            // A Kerberos export's keytab and replay cache are in the private
            // directory, which its process makes its working directory.
            command
                .arg(OWNED)
                .arg(std::process::id().to_string())
                .arg(&handed.settings)
                .arg(cell_word(cell))
                .env("KRB5_KTNAME", "FILE:keytab")
                .env("KRB5RCACHEDIR", ".");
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
                    .and_then(|()| enter(&control, handed))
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

fn own_program(flag: &str) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.arg0("glidenfs").arg(flag);
    command
}

/// PROTOTYPE: first the namespace alone, for the process that stands outside
/// the room (`server::room`).
fn enter(control: &UnixStream, handed: Option<&Handed>) -> io::Result<()> {
    handed.map_or(Ok(()), |h| {
        crate::handover::send(control, b"N", &[h.namespace.as_fd()])
    })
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

/// Write a handed-over export's revocation marker in a confined process of its
/// own, in the export's cgroup. `Ok` only if it reports the marker durable.
pub(super) fn persist_confined(handed: &Handed, cell: Option<&Cell>) -> io::Result<()> {
    let (control, theirs) = UnixStream::pair()?;
    // Its stdout is not the launcher's pipe: the answer is its exit status.
    let mut child = own_program(PERSIST_FLAG)
        .arg(std::process::id().to_string())
        .arg(cell_word(cell))
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .spawn()?;
    let fds = [handed.namespace.as_fd(), handed.private.as_fd()];
    // In the cgroup first: without the descriptors it never takes the ids.
    let sent = cell
        .map_or(Ok(()), |cell| cell.add(child.id()))
        .and_then(|()| crate::handover::send(&control, b"P", &fds));
    drop(control);
    let status = child.wait()?;
    sent?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("the marker's writer: {status}")))
    }
}
