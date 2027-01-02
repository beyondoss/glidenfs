//! The client's control socket: one command is one `SOCK_SEQPACKET` message,
//! answered by one message ([`glidenfs_wire::unix`], as the server's is).
//! Mounts are added and removed, and a newer binary takes them all over: the
//! two decide who serves by the handover kernel, as two servers do.
use crate::{
    log,
    mounts::{Described, Mounts, Spec},
    service::Store,
};
use glidenfs_kernels::handover::{
    New, NewDoes, NewEvent, Old, OldDoes, OldEvent, new_step, old_step,
};
use glidenfs_wire::{
    codec::Xdr,
    unix,
    xdr::{Input, Output},
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    net::{SocketAddrUnix, SocketFlags, sockopt},
};
use std::{
    ffi::OsStr,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};

/// The most bytes of one message.
const MESSAGE: usize = 1 << 16;
/// How long the other process of a handover may take over one message.
const ANSWER: Duration = Duration::from_secs(10);
/// Commands not yet accepted.
const WAITING: i32 = 64;

/// Each message's first word.
mod word {
    pub(super) const ADD: u32 = 1;
    pub(super) const REMOVE: u32 = 2;
    /// A newer binary asks for every mount.
    pub(super) const TAKE_OVER: u32 = 3;
    pub(super) const DONE: u32 = 4;
    pub(super) const REFUSED: u32 = 5;
    /// One mount's name, with its three descriptors.
    pub(super) const MOUNT: u32 = 6;
    /// Every mount has been sent.
    pub(super) const SENT: u32 = 7;
    /// The successor holds them all.
    pub(super) const READY: u32 = 8;
    /// The old process serves no more.
    pub(super) const COMMIT: u32 = 9;
    pub(super) const UNMOUNT: u32 = 10;
    /// With a memory file, which the text is written to.
    pub(super) const METRICS: u32 = 11;
    /// The platform's word to every mount: its milliseconds.
    pub(super) const SLEEP: u32 = 12;
    /// The same: whether this is a copy.
    pub(super) const WOKE: u32 = 13;
    /// The targets of the mounts that did not say yes, each ended by a NUL.
    pub(super) const NOT_ALL: u32 = 14;
}

/// How much longer than its mounts may take, the process is waited for when it
/// is told of a sleep or a wake.
const LATE: Duration = Duration::from_secs(30);

fn message(of: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = of.to_le_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

/// One message: its word, its body and its descriptors.
fn read(socket: impl AsFd) -> io::Result<(u32, Vec<u8>, Vec<OwnedFd>)> {
    let mut bytes = vec![0; MESSAGE];
    let got = unix::message(socket, &mut bytes, unix::Empty::Wait)?;
    if got.cut.is_some() {
        return Err(io::Error::other("a message was cut short"));
    }
    bytes.truncate(got.len);
    let Some((of, body)) = bytes.split_first_chunk::<4>() else {
        return Err(io::ErrorKind::UnexpectedEof.into());
    };
    Ok((u32::from_le_bytes(*of), body.to_vec(), got.fds))
}

fn say(socket: impl AsFd, of: u32, body: &[u8]) -> io::Result<()> {
    unix::send(socket, &message(of, body), &[])
}

/// What a client of the socket may ask.
pub enum Command {
    /// Mount, and answer once programs are answered on it.
    Add(Box<Spec>),
    /// Unmount what is at the path.
    Remove(PathBuf),
    /// Unmount every mount of the process and answer at once, for a shutdown:
    /// what each holds is sent as it ends.
    Unmount,
    /// [`Platform::prepare_sleep`] of every mount, each within this long.
    ///
    /// [`Platform::prepare_sleep`]: crate::platform::Platform::prepare_sleep
    Sleep(Duration),
    /// [`Platform::woke`] of every mount.
    ///
    /// [`Platform::woke`]: crate::platform::Platform::woke
    Woke {
        /// This machine is a copy, not the one that slept.
        copy: bool,
    },
}

impl Command {
    fn encode(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::Add(spec) => {
                let mut out = Output::default();
                let described = Described {
                    spec: (**spec).clone(),
                    compaction: None,
                };
                described
                    .encode(&mut out)
                    .map_err(|_| io::Error::other("a mount that cannot be described"))?;
                Ok(message(word::ADD, &out.0))
            }
            Self::Remove(target) => {
                Ok(message(word::REMOVE, target.as_os_str().as_encoded_bytes()))
            }
            Self::Unmount => Ok(message(word::UNMOUNT, &[])),
            Self::Sleep(patience) => {
                let millis = u64::try_from(patience.as_millis()).unwrap_or(u64::MAX);
                Ok(message(word::SLEEP, &millis.to_le_bytes()))
            }
            Self::Woke { copy } => Ok(message(word::WOKE, &[u8::from(*copy)])),
        }
    }
}

fn connect(path: &Path) -> io::Result<OwnedFd> {
    let socket = unix::socket(SocketFlags::empty())?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket)
}

/// Send `command` to the client serving at `socket`, and wait for its answer.
pub fn ask(socket: &Path, command: &Command) -> io::Result<()> {
    let line = connect(socket)?;
    unix::send(&line, &command.encode()?, &[])?;
    match read(&line)? {
        (word::DONE, ..) => Ok(()),
        (_, why, _) => Err(io::Error::other(String::from_utf8_lossy(&why).into_owned())),
    }
}

/// The metrics of the client serving at `socket`.
pub fn metrics(socket: &Path) -> io::Result<String> {
    let line = connect(socket)?;
    sockopt::set_socket_timeout(&line, sockopt::Timeout::Recv, Some(ANSWER))?;
    sockopt::set_socket_timeout(&line, sockopt::Timeout::Send, Some(ANSWER))?;
    let page = unix::page()?;
    unix::send(&line, &message(word::METRICS, &[]), &[page.as_fd()])?;
    match read(&line)? {
        (word::DONE, ..) => {
            let mut text = Vec::new();
            unix::print(page, &mut text)?;
            String::from_utf8(text).map_err(io::Error::other)
        }
        (_, why, _) => Err(io::Error::other(String::from_utf8_lossy(&why).into_owned())),
    }
}

/// Say `command`, a sleep or a wake, to the client serving at `socket`: the
/// targets of the mounts that did not say yes, none when all did. An error says
/// nothing of any mount, and comes no later than [`LATE`] after the time the
/// mounts were given.
pub fn tell(socket: &Path, command: &Command) -> io::Result<Vec<PathBuf>> {
    let patience = match command {
        Command::Sleep(patience) => *patience,
        Command::Woke { .. } => Duration::ZERO,
        _ => return Err(io::Error::other("neither a sleep nor a wake")),
    };
    let line = connect(socket)?;
    let limit = patience.saturating_add(LATE);
    sockopt::set_socket_timeout(&line, sockopt::Timeout::Recv, Some(limit))?;
    unix::send(&line, &command.encode()?, &[])?;
    match read(&line)? {
        (word::DONE, ..) => Ok(Vec::new()),
        (word::NOT_ALL, targets, _) => Ok(targets
            .split(|byte| *byte == 0)
            .filter(|target| !target.is_empty())
            .map(|target| PathBuf::from(OsStr::from_bytes(target)))
            .collect()),
        (_, why, _) => Err(io::Error::other(String::from_utf8_lossy(&why).into_owned())),
    }
}

/// The answer to a sleep or a wake.
fn told(line: &OwnedFd, refused: &[PathBuf]) -> io::Result<()> {
    if refused.is_empty() {
        return say(line, word::DONE, &[]);
    }
    let mut targets = Vec::new();
    for target in refused {
        targets.extend_from_slice(target.as_os_str().as_bytes());
        targets.push(0);
    }
    say(line, word::NOT_ALL, &targets)
}

/// Take every mount from the client serving at `socket`, which ends.
fn take_over(socket: &Path) -> io::Result<Vec<(String, OwnedFd)>> {
    let line = connect(socket)?;
    sockopt::set_socket_timeout(&line, sockopt::Timeout::Recv, Some(ANSWER))?;
    say(&line, word::TAKE_OVER, &[])?;
    let mut new = New::Loading;
    let mut held = Vec::new();
    loop {
        let event = match read(&line) {
            Ok((word::MOUNT, name, fds)) => {
                let name = String::from_utf8_lossy(&name).into_owned();
                if fds.len() == crate::mounts::KINDS.len() {
                    let kinds = crate::mounts::KINDS.iter();
                    held.extend(kinds.zip(fds).map(|(k, fd)| (format!("{name}-{k}"), fd)));
                    continue;
                }
                NewEvent::Failed
            }
            Ok((word::SENT, ..)) => NewEvent::Loaded,
            Ok((word::COMMIT, ..)) => NewEvent::Commit,
            Ok(_) => NewEvent::Abort,
            // Ended with neither: nobody says that process is gone.
            Err(_) => NewEvent::Lost { dead: false },
        };
        let (next, does) = new_step(new, event);
        new = next;
        match does {
            NewDoes::Nothing => {}
            NewDoes::SayReady => say(&line, word::READY, &[])?,
            NewDoes::Serve => break,
            NewDoes::Exit => return Err(io::Error::other("the handover did not happen")),
        }
    }
    // Its threads may still run: the socket ends once the process has.
    while !matches!(read(&line), Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof) {}
    Ok(held)
}

/// The old side of a handover. Returns only if this process goes on.
fn give(mounts: &Mounts, line: &OwnedFd) -> io::Result<()> {
    sockopt::set_socket_timeout(line, sockopt::Timeout::Recv, Some(ANSWER))?;
    sockopt::set_socket_timeout(line, sockopt::Timeout::Send, Some(ANSWER))?;
    let (old, _) = old_step(Old::Serving, OldEvent::Asked);
    mounts
        .descriptors(|name, fds| unix::send(line, &message(word::MOUNT, name.as_bytes()), &fds))?;
    say(line, word::SENT, &[])?;
    let ready = matches!(read(line), Ok((word::READY, ..)));
    let event = if ready {
        OldEvent::Ready
    } else {
        OldEvent::Failed
    };
    let (old, does) = old_step(old, event);
    if does != OldDoes::SendCommit {
        return Err(io::Error::other("the successor did not take the mounts"));
    }
    let sent = say(line, word::COMMIT, &[]).is_ok();
    match old_step(old, OldEvent::Committed { sent }).1 {
        // What it holds is in the memory files and the logs, as at any death.
        OldDoes::Exit => std::process::exit(0),
        _ => Err(io::Error::other("the commit was not sent")),
    }
}

/// One connection: one command, one answer.
fn answer(mounts: &Mounts, gate: &RwLock<()>, line: &OwnedFd) {
    if let Err(e) = serve_one(mounts, gate, line) {
        log(format_args!("a command failed: {e}"));
        if let Err(e) = say(line, word::REFUSED, e.to_string().as_bytes()) {
            log(format_args!("and its answer: {e}"));
        }
    }
}

fn serve_one(mounts: &Mounts, gate: &RwLock<()>, line: &OwnedFd) -> io::Result<()> {
    let asked = sockopt::socket_peercred(line)?;
    if asked.uid.as_raw() != 0 && asked.uid != rustix::process::geteuid() {
        return Err(io::Error::other("asked by another user"));
    }
    let (of, body, fds) = read(line)?;
    // A handover waits for every change to the mounts, and holds off more.
    let changing = || {
        gate.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    match of {
        word::ADD => {
            let _changing = changing();
            let mut input = Input(&body);
            let described = Described::decode(&mut input)
                .and_then(|d| input.end().map(|()| d))
                .map_err(|_| io::Error::other("a mount that does not decode"))?;
            mounts.add(described.spec)?;
        }
        word::REMOVE => {
            let _changing = changing();
            let target =
                std::ffi::OsString::from(String::from_utf8(body).map_err(io::Error::other)?);
            mounts.remove(Path::new(&target))?;
        }
        word::UNMOUNT => {
            let _changing = changing();
            mounts.unmount()?;
        }
        // Waits for nothing: not for a change to the mounts either.
        word::METRICS => {
            let Ok([page]) = <[OwnedFd; 1]>::try_from(fds) else {
                return Err(io::Error::other("METRICS takes one file"));
            };
            unix::put(page, mounts.metrics().as_str())?;
        }
        word::SLEEP => {
            let _changing = changing();
            let millis = body
                .try_into()
                .map_err(|_| io::Error::other("no time given"))?;
            let patience = Duration::from_millis(u64::from_le_bytes(millis));
            return told(line, &mounts.prepare_sleep(patience)?);
        }
        word::WOKE => {
            let _changing = changing();
            let copy = match body.as_slice() {
                [0] => false,
                [1] => true,
                _ => return Err(io::Error::other("neither the same nor a copy")),
            };
            return told(line, &mounts.woke(copy)?);
        }
        word::TAKE_OVER => {
            let _alone = gate
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return give(mounts, line);
        }
        _ => return Err(io::Error::other("no such command")),
    }
    say(line, word::DONE, &[])
}

/// The product's process: serve the mounts the service manager kept and, with
/// `from`, those of the client now serving at `socket`; then those `socket` is
/// told to add.
pub fn serve(socket: &Path, from: bool) -> io::Result<()> {
    let mounts = Arc::new(Mounts::new(Store::from_env())?);
    mounts.adopt()?;
    if from {
        mounts.take_up(take_over(socket)?)?;
        // The old process has ended, though its listener may not have yet.
        match rustix::fs::unlink(socket) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let listener = unix::bind(socket)?;
    rustix::net::listen(&listener, WAITING)?;
    let gate = Arc::new(RwLock::new(()));
    let serving = Arc::clone(&mounts);
    // Each command has a thread: one that waits for its server holds up none.
    let accepted = move || -> io::Result<()> {
        loop {
            poll(&mut [PollFd::new(&listener, PollFlags::IN)], None)?;
            let line = match rustix::net::accept_with(&listener, SocketFlags::CLOEXEC) {
                Ok(line) => line,
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            };
            let (mounts, gate) = (Arc::clone(&serving), Arc::clone(&gate));
            thread::Builder::new().spawn(move || answer(&mounts, &gate, &line))?;
        }
    };
    thread::Builder::new().spawn(move || {
        if let Err(e) = accepted() {
            log(format_args!("no more commands are heard: {e}"));
        }
    })?;
    Store::from_env().ready()?;
    mounts.wait(true)
}
