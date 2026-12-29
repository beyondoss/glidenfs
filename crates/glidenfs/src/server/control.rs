//! The control socket: a Unix `SOCK_SEQPACKET` socket only root can connect
//! to. One command is one message, and it carries its own descriptors; one
//! answer or event is one message. Any client may send a command; every client
//! is told everything said, and picks out the volumes it asked about. Nothing
//! here waits for a client, as the one thread that runs this also adds and
//! stops every volume: what a client's socket has no room for is kept for it,
//! and one that takes none of it is dropped.
use super::{
    protocol::{COMMAND_MAX, Line, Said, Unread},
    takeover::{Fds, Received},
};
use crate::{handover, report::report};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::Mode,
    io::Errno,
    net::{AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType},
};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    time::{Duration, Instant},
};

/// Clients at once: the launcher and the `glidenfs add` commands it runs.
const CLIENTS: usize = 64;
/// How long a client may take nothing of what waits for it.
const TAKE_WITHIN: Duration = Duration::from_secs(1);
/// The most bytes of messages kept for one client: more than what a new one is
/// told of ten thousand volumes.
const MOST_OWED: usize = 1 << 20;

fn socket(flags: SocketFlags) -> rustix::io::Result<OwnedFd> {
    rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        flags | SocketFlags::CLOEXEC,
        None,
    )
}

/// A socket bound and not yet listening: no one can connect until the server
/// has given up what it must.
pub(super) struct Bound(OwnedFd);

/// Bind `path`, mode 0600, over a socket no server answers on.
pub(super) fn bind(path: &Path) -> io::Result<Bound> {
    let address = SocketAddrUnix::new(path)?;
    // Nonblocking: a server too busy to accept still answers.
    match rustix::net::connect(&socket(SocketFlags::NONBLOCK)?, &address) {
        Ok(()) | Err(Errno::AGAIN) => {
            return Err(io::Error::other("a server already answers on it"));
        }
        // `PROTOTYPE`: a socket of another type, which no server here listens on.
        Err(Errno::CONNREFUSED | Errno::PROTOTYPE) => {
            #[allow(
                clippy::disallowed_methods,
                reason = "the control socket, not a volume"
            )]
            std::fs::remove_file(path)?;
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let socket = socket(SocketFlags::NONBLOCK)?;
    let before = rustix::process::umask(Mode::RWXG | Mode::RWXO | Mode::XUSR);
    let bound = rustix::net::bind(&socket, &address);
    rustix::process::umask(before);
    bound?;
    Ok(Bound(socket))
}

impl Bound {
    pub(super) fn listen(self) -> io::Result<Control> {
        rustix::net::listen(&self.0, i32::try_from(CLIENTS).unwrap_or(i32::MAX))?;
        Ok(Control {
            listener: self.0,
            clients: BTreeMap::new(),
            next: 0,
            command: vec![0; COMMAND_MAX].into_boxed_slice(),
        })
    }
}

/// Which client, for as long as the server runs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ClientId(u64);

/// Whose descriptor woke the poll.
#[derive(Clone, Copy)]
pub(super) enum Source {
    Listener,
    Client(ClientId),
}

/// The socket and its clients, as a successor takes them up: each client with
/// the messages it has not taken.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct CarriedControl {
    listener: u32,
    clients: Vec<(u64, u32, Vec<String>)>,
    next: u64,
}

struct Client {
    socket: OwnedFd,
    /// Messages its socket had no room for, oldest first.
    owed: VecDeque<String>,
    owed_bytes: usize,
    /// Since when it has taken nothing of them.
    stalled: Option<Instant>,
}

pub(super) struct Control {
    listener: OwnedFd,
    clients: BTreeMap<ClientId, Client>,
    next: u64,
    /// Where each command is read.
    command: Box<[u8]>,
}

impl Control {
    pub(super) fn carry<'a>(&'a self, fds: &mut Fds<'a>) -> CarriedControl {
        let clients = self
            .clients
            .iter()
            .map(|(id, client)| {
                let at = fds.add(client.socket.as_fd());
                (id.0, at, client.owed.iter().cloned().collect())
            })
            .collect();
        CarriedControl {
            listener: fds.add(self.listener.as_fd()),
            clients,
            next: self.next,
        }
    }

    pub(super) fn adopted(carried: CarriedControl, fds: &mut Received) -> io::Result<Self> {
        let clients = carried
            .clients
            .into_iter()
            .map(|(id, at, owed)| {
                let client = Client {
                    socket: fds.take(at)?,
                    owed_bytes: owed.iter().map(String::len).sum(),
                    owed: owed.into(),
                    stalled: None,
                };
                Ok((ClientId(id), client))
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            listener: fds.take(carried.listener)?,
            clients,
            next: carried.next,
            command: vec![0; COMMAND_MAX].into_boxed_slice(),
        })
    }

    /// What to wait on: every client, then the listener.
    pub(super) fn polled(&self) -> impl Iterator<Item = (Source, BorrowedFd<'_>, PollFlags)> {
        let clients = self.clients.iter().map(|(&id, client)| {
            let mut flags = PollFlags::IN;
            flags.set(PollFlags::OUT, !client.owed.is_empty());
            (Source::Client(id), client.socket.as_fd(), flags)
        });
        let listener = (Source::Listener, self.listener.as_fd(), PollFlags::IN);
        clients.chain(std::iter::once(listener))
    }

    /// Take a waiting client, which is told `now`: what it missed.
    pub(super) fn accept(&mut self, now: &[Said]) {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        match rustix::net::accept_with(&self.listener, flags) {
            Ok(socket) if self.clients.len() < CLIENTS => {
                let mut client = Client {
                    socket,
                    owed: VecDeque::new(),
                    owed_bytes: 0,
                    stalled: None,
                };
                if kept(now.iter().try_for_each(|said| client.owe(said))) {
                    self.next = self.next.saturating_add(1);
                    self.clients.insert(ClientId(self.next), client);
                }
            }
            Ok(_) => report(format_args!("control: too many clients")),
            Err(Errno::AGAIN) => {}
            Err(e) => report(format_args!("control: {e}")),
        }
    }

    /// Say `said` to every client.
    pub(super) fn say(&mut self, said: &Said) {
        self.clients.retain(|_, client| kept(client.owe(said)));
    }

    /// Hand each client what it now has room for.
    pub(super) fn flush(&mut self) {
        self.clients.retain(|_, client| kept(client.flush()));
    }

    /// One message of `client`, which poll said has something: its command and
    /// descriptors. A message that is none is answered to it alone, and a
    /// client that has gone is forgotten.
    pub(super) fn read(&mut self, client: ClientId) -> Option<(Line, Vec<OwnedFd>)> {
        let held = self.clients.get_mut(&client)?;
        let message = match handover::message(&held.socket, &mut self.command) {
            Ok(message) => message,
            Err(e) => {
                // `ConnectionReset`, said once: it has gone with messages of
                // ours unread, and what it sent is still to be read.
                if !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionReset
                ) {
                    report(format_args!("control: {e}"));
                    self.clients.remove(&client);
                }
                return None;
            }
        };
        let empty = message.len == 0 && message.fds.is_empty() && message.cut.is_none();
        if empty && hung_up(&held.socket) {
            self.clients.remove(&client);
            return None;
        }
        let words = self.command.get(..message.len).unwrap_or_default();
        match command(words, message) {
            Ok(command) => Some(command),
            Err(why) => {
                let said = Said::Unread(why);
                report(format_args!("control: {said}"));
                if !kept(held.owe(&said)) {
                    self.clients.remove(&client);
                }
                None
            }
        }
    }

    /// At the process's end, and only then, wait for the clients to take what
    /// they are owed: the last `STOPPED` of each volume.
    pub(super) fn drain(mut self) {
        let end = Instant::now().checked_add(TAKE_WITHIN);
        loop {
            self.flush();
            let mut owed: Vec<_> = self
                .clients
                .values()
                .filter(|c| !c.owed.is_empty())
                .map(|c| PollFd::new(&c.socket, PollFlags::OUT))
                .collect();
            let left = end.map(|end| end.saturating_duration_since(Instant::now()));
            let Some(left) = left.filter(|left| !left.is_zero() && !owed.is_empty()) else {
                break;
            };
            match Timespec::try_from(left).map(|limit| poll(&mut owed, Some(&limit))) {
                Ok(Ok(_) | Err(Errno::INTR)) => {}
                Ok(Err(e)) => {
                    report(format_args!("control: {e}"));
                    break;
                }
                Err(e) => {
                    report(format_args!("control: {e}"));
                    break;
                }
            }
        }
    }
}

/// The command `words` and `message` are, if they are one.
fn command(words: &[u8], message: handover::Message) -> Result<(Line, Vec<OwnedFd>), Unread> {
    match message.cut {
        Some(handover::Cut::Descriptors) => return Err(Unread::Descriptors),
        Some(handover::Cut::Payload) => return Err(Unread::Truncated),
        None => {}
    }
    // The sender is told which; the error says only that it is no command.
    let Ok(line) = Line::parse(words) else {
        return Err(Unread::Invalid);
    };
    // `ADD` and `LISTEN` answer for their own, by the volume they name.
    if matches!(line, Line::Stop(_)) && !message.fds.is_empty() {
        return Err(Unread::Descriptors);
    }
    Ok((line, message.fds))
}

/// Whether the other end of `socket` is closed: an empty read is that, or an
/// empty message.
fn hung_up(socket: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(socket, PollFlags::RDHUP)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // An error says nothing for keeping it.
    poll(&mut fds, Some(&now)).is_err()
        || fds.iter().any(|fd| {
            fd.revents()
                .intersects(PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR)
        })
}

/// Whether a client stays, saying why not: a launcher dropped hears no
/// `STOPPED` or `DOWN`, so it is not done silently.
fn kept(told: io::Result<()>) -> bool {
    told.map_err(|e| {
        report(format_args!(
            "control: a client that took no message was dropped: {e}"
        ));
    })
    .is_ok()
}

impl Client {
    /// Keep `said` for it and hand over what it has room for; an error when it
    /// is to be dropped.
    fn owe(&mut self, said: &Said) -> io::Result<()> {
        let message = said.to_string();
        self.owed_bytes = self.owed_bytes.saturating_add(message.len());
        self.owed.push_back(message);
        self.flush()?;
        if self.owed_bytes > MOST_OWED {
            return Err(io::Error::other("too much waits for it"));
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        while let Some(message) = self.owed.front() {
            let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
            match rustix::net::send(&self.socket, message.as_bytes(), flags) {
                Ok(_) => {
                    self.owed_bytes = self.owed_bytes.saturating_sub(message.len());
                    self.owed.pop_front();
                    self.stalled = None;
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    let since = *self.stalled.get_or_insert_with(Instant::now);
                    if since.elapsed() >= TAKE_WITHIN {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}
