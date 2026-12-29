//! The control socket: a Unix stream socket only root can connect to. Any
//! client may send a command; every client is told every line, and picks out
//! the volumes it asked about. No read of a client waits, and a line waits
//! only so long for one that takes it slowly, which is then dropped: the one
//! thread that runs this also adds and stops every volume.
use super::{
    commands::Commands,
    protocol::{LINE_MAX, Line, Said},
};
use crate::report::report;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::Mode,
    net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType},
};
use std::{
    io::{self, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::{UnixListener, UnixStream},
    },
    path::Path,
    time::{Duration, Instant},
};

/// Clients at once: the launcher and the `glidenfs add` commands it runs.
const CLIENTS: usize = 64;
/// How long the server waits, in all, for a client to take lines before it
/// takes one again without being waited for.
const SEND_WITHIN: Duration = Duration::from_secs(1);
/// What one read takes.
const READ: usize = 4096;

/// A socket bound and not yet listening: no one can connect until the server
/// has given up what it must.
pub(super) struct Bound(OwnedFd);

/// Bind `path`, mode 0600, over a socket no server answers on.
pub(super) fn bind(path: &Path) -> io::Result<Bound> {
    match UnixStream::connect(path) {
        Ok(_) => return Err(io::Error::other("a server already answers on it")),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            #[allow(
                clippy::disallowed_methods,
                reason = "the control socket, not a volume"
            )]
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let before = rustix::process::umask(Mode::RWXG | Mode::RWXO | Mode::XUSR);
    let bound = rustix::net::bind(&socket, &SocketAddrUnix::new(path)?);
    rustix::process::umask(before);
    bound?;
    Ok(Bound(socket))
}

impl Bound {
    pub(super) fn listen(self) -> io::Result<Control> {
        rustix::net::listen(&self.0, i32::try_from(CLIENTS).unwrap_or(i32::MAX))?;
        let listener = UnixListener::from(self.0);
        listener.set_nonblocking(true)?;
        Ok(Control {
            listener,
            clients: Vec::new(),
        })
    }
}

struct Client {
    stream: UnixStream,
    commands: Commands,
    /// Descriptors that came and whose line is not yet whole.
    fds: Vec<OwnedFd>,
    /// Time spent waiting for it since it last took a line at once.
    stalled: Duration,
    gone: bool,
}

pub(super) struct Control {
    listener: UnixListener,
    clients: Vec<Client>,
}

impl Control {
    /// Forget the clients that have gone. Only between turns: until the next
    /// call, `read` knows a client by its place in `descriptors`, so a client
    /// lost meanwhile keeps its place.
    pub(super) fn reap(&mut self) {
        self.clients.retain(|c| !c.gone);
    }

    /// What to wait on: the listener, then every client.
    pub(super) fn descriptors(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        std::iter::once(self.listener.as_fd()).chain(self.clients.iter().map(|c| c.stream.as_fd()))
    }

    /// Take a waiting client, which is told `now`: what it missed.
    pub(super) fn accept(&mut self, now: &[Said]) {
        let taken = self.listener.accept().and_then(|(stream, _)| {
            stream.set_nonblocking(true)?;
            Ok(stream)
        });
        match taken {
            Ok(stream) if self.clients.len() < CLIENTS => {
                let mut client = Client {
                    stream,
                    commands: Commands::longest(LINE_MAX),
                    fds: Vec::new(),
                    stalled: Duration::ZERO,
                    gone: false,
                };
                match now.iter().try_for_each(|said| tell(&mut client, said)) {
                    Ok(()) => self.clients.push(client),
                    Err(e) => report(format_args!("control: a new client took no line: {e}")),
                }
            }
            Ok(_) => report(format_args!("control: too many clients")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => report(format_args!("control: {e}")),
        }
    }

    /// Say `said` to every client.
    pub(super) fn say(&mut self, said: &Said) {
        for client in self.clients.iter_mut().filter(|c| !c.gone) {
            // Not silently: a launcher dropped hears no STOPPED or DOWN.
            if let Err(e) = tell(client, said) {
                report(format_args!(
                    "control: a client that took no line was dropped: {e}"
                ));
                client.gone = true;
            }
        }
    }

    /// One read of client `at`, which poll said has something: its commands,
    /// each with the descriptors sent with it. A client that says no command,
    /// or has gone, is dropped.
    pub(super) fn read(&mut self, at: usize) -> Vec<(Line, Vec<OwnedFd>)> {
        let Some(client) = self.clients.get_mut(at).filter(|c| !c.gone) else {
            return Vec::new();
        };
        let mut lines = Vec::new();
        match client.read(&mut lines) {
            Ok(true) => {}
            Ok(false) => client.gone = true,
            Err(e) => {
                report(format_args!("control: {e}"));
                client.gone = true;
            }
        }
        lines
    }
}

impl Client {
    /// Whether the client is still there.
    fn read(&mut self, lines: &mut Vec<(Line, Vec<OwnedFd>)>) -> io::Result<bool> {
        let mut buffer = [0; READ];
        let (count, fds) = match crate::handover::message(&self.stream, &mut buffer) {
            // Nothing there after all: never waited for.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            read => read?,
        };
        // A read never crosses into another send's descriptors, so these
        // belong to the line this read ends, or to the one it leaves open.
        let arrived = !fds.is_empty();
        self.fds.extend(fds);
        if self.fds.len() > super::protocol::HANDED {
            return Err(super::usage());
        }
        let data = buffer.get(..count).unwrap_or_default();
        // The kernel ends a read with the send that carried descriptors, and
        // may put earlier sends in front of it: ones that came just now with
        // an unfinished line are that line's.
        let unfinished = arrived && !data.ends_with(b"\n");
        let before = lines.len();
        self.commands.feed(data, |line| {
            lines.push((Line::parse(line)?, Vec::new()));
            Ok(())
        })?;
        let read = lines.get_mut(before..).unwrap_or_default();
        if !unfinished && !self.fds.is_empty() && !read.is_empty() {
            let Some((_, held)) = owner(read) else {
                lines.truncate(before);
                return Err(super::usage());
            };
            *held = std::mem::take(&mut self.fds);
        }
        Ok(count != 0)
    }
}

/// Whose the descriptors are, of the lines one read ended: the only line, or
/// the only one of a kind that takes any.
fn owner(read: &mut [(Line, Vec<OwnedFd>)]) -> Option<&mut (Line, Vec<OwnedFd>)> {
    if read.len() == 1 {
        return read.first_mut();
    }
    let mut takers = read
        .iter_mut()
        .filter(|(line, _)| matches!(line, Line::Listen(_) | Line::Add(_)));
    let taker = takers.next()?;
    takers.next().is_none().then_some(taker)
}

/// Give the client the line; an error when it did not take it in time.
fn tell(client: &mut Client, said: &Said) -> io::Result<()> {
    let line = format!("{said}\n");
    let mut rest = line.as_bytes();
    let mut waited = false;
    while !rest.is_empty() {
        match client.stream.write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => rest = rest.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                waited = true;
                wait_to_write(client)?;
            }
            Err(e) => return Err(e),
        }
    }
    if !waited {
        client.stalled = Duration::ZERO;
    }
    Ok(())
}

/// Wait for room, out of what is left of [`SEND_WITHIN`].
fn wait_to_write(client: &mut Client) -> io::Result<()> {
    let left = SEND_WITHIN.saturating_sub(client.stalled);
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let limit = Timespec::try_from(left).map_err(io::Error::other)?;
    let from = Instant::now();
    let mut fds = [PollFd::new(&client.stream, PollFlags::OUT)];
    let polled = poll(&mut fds, Some(&limit));
    client.stalled = client.stalled.saturating_add(from.elapsed());
    match polled {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// ARCHITECTURE, control socket: a client that reads nothing is dropped,
    /// not waited for, and the server says so. A unit test: what a socket
    /// takes before it blocks is the kernel's, so it is filled directly.
    #[test]
    fn a_client_that_takes_no_line_is_dropped_and_it_is_said() -> io::Result<()> {
        let (stream, _unread) = UnixStream::pair()?;
        stream.set_nonblocking(true)?;
        let path = std::env::temp_dir().join(format!("gnfs-control-{}", std::process::id()));
        let mut control = bind(&path)?.listen()?;
        control.clients.push(Client {
            stream,
            commands: Commands::longest(LINE_MAX),
            fds: Vec::new(),
            stalled: Duration::ZERO,
            gone: false,
        });
        let before = crate::report::reported();
        let said = Said::Held((std::net::Ipv4Addr::LOCALHOST, 2049), true);
        for _ in 0..100_000 {
            control.say(&said);
            control.reap();
            if control.clients.is_empty() {
                break;
            }
        }
        #[allow(clippy::disallowed_methods, reason = "the test's own socket")]
        std::fs::remove_file(&path)?;
        assert!(control.clients.is_empty(), "it was waited for");
        let said = crate::report::reports_since(before);
        assert!(said.iter().any(|l| l.contains("was dropped")), "{said:?}");
        Ok(())
    }

    /// ARCHITECTURE, control socket: losing a client between the poll and the
    /// read leaves the others where the poll saw them. A read of another
    /// client would block the control thread for good. A unit test: the loss
    /// has to fall between two calls of one turn.
    #[test]
    fn a_client_lost_after_the_poll_moves_no_other() -> io::Result<()> {
        let path = std::env::temp_dir().join(format!("gnfs-control-lost-{}", std::process::id()));
        let mut control = bind(&path)?.listen()?;
        let mut peers = Vec::new();
        for _ in 0..3 {
            let (stream, peer) = UnixStream::pair()?;
            stream.set_nonblocking(true)?;
            control.clients.push(Client {
                stream,
                commands: Commands::longest(LINE_MAX),
                fds: Vec::new(),
                stalled: Duration::ZERO,
                gone: false,
            });
            peers.push(peer);
        }
        // The first has gone, the second has said something, the third nothing.
        drop(peers.remove(0));
        peers
            .first_mut()
            .ok_or_else(|| io::Error::other("no second client"))?
            .write_all(b"STOP 127.0.0.1 2049\n")?;
        control.say(&Said::Held((std::net::Ipv4Addr::LOCALHOST, 2049), true));
        // A read of the one that said nothing returns at once, whatever the
        // poll is taken to have said.
        assert!(control.read(2).is_empty());
        let lines = control.read(1);
        #[allow(clippy::disallowed_methods, reason = "the test's own socket")]
        std::fs::remove_file(&path)?;
        assert!(matches!(lines.as_slice(), [(Line::Stop(_), _)]));
        control.reap();
        assert_eq!(control.clients.len(), 2);
        Ok(())
    }

    // Unit: a launcher that sends one line and waits never does this, so no
    // run of one shows it.
    #[test]
    fn descriptors_with_two_lines_are_refused() -> io::Result<()> {
        // Both lines are good ones: only the descriptors are wrong with them.
        for (first, rest) in [
            ("", "STOP 127.0.0.1 1\nSTOP 127.0.0.1 2\n"),
            ("STOP 127.0.0.1", " 1\nSTOP 127.0.0.1 2\n"),
        ] {
            let (mut far, near) = UnixStream::pair()?;
            let mut client = Client {
                stream: near,
                commands: Commands::longest(LINE_MAX),
                fds: Vec::new(),
                stalled: Duration::ZERO,
                gone: false,
            };
            let mut lines = Vec::new();
            let fd = far.try_clone()?;
            if first.is_empty() {
                crate::handover::send(&far, rest.as_bytes(), &[fd.as_fd()])?;
            } else {
                crate::handover::send(&far, first.as_bytes(), &[fd.as_fd()])?;
                assert!(client.read(&mut lines)?);
                far.write_all(rest.as_bytes())?;
            }
            assert!(client.read(&mut lines).is_err(), "{first:?}");
            assert!(lines.is_empty(), "a line was taken");
        }
        Ok(())
    }

    // Unit: the kernel joins two sends only when the server reads late, which
    // no run can arrange.
    #[test]
    fn descriptors_read_behind_an_earlier_line_are_the_listens() -> io::Result<()> {
        let (far, near) = UnixStream::pair()?;
        let mut client = Client {
            stream: near,
            commands: Commands::longest(LINE_MAX),
            fds: Vec::new(),
            stalled: Duration::ZERO,
            gone: false,
        };
        (&far).write_all(b"STOP 127.0.0.1 1\n")?;
        let fd = far.try_clone()?;
        crate::handover::send(&far, b"LISTEN 127.0.0.1 2\n", &[fd.as_fd()])?;
        let mut lines = Vec::new();
        assert!(client.read(&mut lines)?);
        assert!(
            matches!(
                lines.as_slice(),
                [(Line::Stop(_), none), (Line::Listen(_), one)] if none.is_empty() && one.len() == 1
            ),
            "one read took both, and the descriptor is the second's"
        );
        Ok(())
    }
}
