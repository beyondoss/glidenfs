//! The connection's `TcpStream`. It is private to this file: the rest of the
//! server can read it, wait for it and close it, and only a
//! [`super::ReplyStream`] can write it.
use super::Transport;
use rustix::io::ioctl_fionread;
use rustix::net::{RecvFlags, SendAncillaryBuffer, SendFlags, recv, sendmsg};
use std::{
    io::{self, IoSlice, Read},
    net::{IpAddr, Shutdown, TcpStream},
    os::fd::{AsFd, BorrowedFd},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// A connection with no authenticated RPC yet gets this long to make one
/// (RFC 2203 negotiation included), then the normal idle timeout applies.
pub(crate) const PRE_AUTH: Duration = Duration::from_secs(5);

/// The total pre-authentication deadline of a connection: it ends at the
/// first authenticated RPC and never returns.
struct PreAuth {
    until: Option<Instant>,
    cleared: AtomicBool,
}

/// A timeout as the server last set it, kept so that asking for it costs no
/// system call. Zero: none.
struct Timeout(AtomicU64);

impl Timeout {
    fn new(limit: Option<Duration>) -> Self {
        let timeout = Self(AtomicU64::new(0));
        timeout.set(limit);
        timeout
    }

    fn set(&self, limit: Option<Duration>) {
        // Past u64 nanoseconds, five centuries, is no limit either way.
        let nanos = limit.map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(0));
        self.0.store(nanos, Ordering::Release);
    }

    fn get(&self) -> Option<Duration> {
        let nanos = self.0.load(Ordering::Acquire);
        (nanos != 0).then(|| Duration::from_nanos(nanos))
    }
}

pub(crate) struct Socket {
    stream: TcpStream,
    preauth: PreAuth,
    /// How long a read may see nothing, and a write make no progress.
    read_idle: Timeout,
    write_idle: Timeout,
}

impl Socket {
    /// Takes the stream by value. `preauth` starts the deadline of a peer
    /// that has still to authenticate.
    pub(crate) fn new(stream: TcpStream, preauth: bool) -> Self {
        // A failed query is a dead socket, which its first read reports.
        let read_idle = Timeout::new(stream.read_timeout().unwrap_or_default());
        let write_idle = Timeout::new(stream.write_timeout().unwrap_or_default());
        Self {
            stream,
            read_idle,
            write_idle,
            preauth: PreAuth {
                until: preauth.then(|| Instant::now() + PRE_AUTH),
                cleared: AtomicBool::new(false),
            },
        }
    }

    /// Send small replies at once, and end a peer idle for `idle` in either
    /// direction.
    pub(crate) fn configure(&self, idle: Duration) -> io::Result<()> {
        self.stream.set_nodelay(true)?;
        self.set_idle(idle)
    }

    fn set_idle(&self, idle: Duration) -> io::Result<()> {
        self.stream.set_read_timeout(Some(idle))?;
        self.stream.set_write_timeout(Some(idle))?;
        self.read_idle.set(Some(idle));
        self.write_idle.set(Some(idle));
        Ok(())
    }

    /// The peer authenticated: the deadline ends and `idle` applies.
    pub(crate) fn authenticated(&self, idle: Duration) -> io::Result<()> {
        self.preauth.cleared.store(true, Ordering::Release);
        self.set_idle(idle)
    }

    /// The time left before the pre-authentication deadline, or `TimedOut`
    /// once it has passed.
    pub(super) fn preauth_left(&self) -> io::Result<Option<Duration>> {
        if self.preauth.cleared.load(Ordering::Acquire) {
            return Ok(None);
        }
        self.preauth
            .until
            .map(|until| {
                until
                    .checked_duration_since(Instant::now())
                    .filter(|left| !left.is_zero())
                    .ok_or_else(|| io::ErrorKind::TimedOut.into())
            })
            .transpose()
    }

    /// How long a read may see nothing, and a write make no progress.
    pub(super) fn timeouts(&self) -> (Option<Duration>, Option<Duration>) {
        (self.read_idle.get(), self.write_idle.get())
    }

    /// Read, waiting for at most the idle timeout. A drip of bytes cannot
    /// carry a peer past the pre-authentication deadline.
    pub(super) fn read_blocking(&self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.preauth_left()? {
            self.stream.set_read_timeout(Some(left))?;
        }
        (&self.stream).read(buf)
    }

    /// Read what has arrived; `WouldBlock` if nothing has.
    pub(super) fn read_now(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.preauth_left()?;
        Ok(recv(&self.stream, buf, RecvFlags::DONTWAIT)?.0)
    }

    /// Bytes that have arrived and are not yet read.
    pub(super) fn arrived(&self) -> usize {
        // A failed query is a dead socket, which the next read reports.
        usize::try_from(ioctl_fionread(&self.stream).unwrap_or(0)).unwrap_or(usize::MAX)
    }

    pub(crate) fn peer(&self) -> Option<IpAddr> {
        self.stream.peer_addr().ok().map(|a| a.ip())
    }

    /// Wake the reader with end of stream; replies still go out.
    pub(crate) fn stop_reading(&self) {
        // Fails only when the connection is already gone.
        drop(self.stream.shutdown(Shutdown::Read));
    }

    pub(super) fn descriptor(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

impl Transport for std::sync::Arc<Socket> {
    fn write_now(&self, records: &[IoSlice<'_>]) -> io::Result<usize> {
        Ok(sendmsg(
            &self.stream,
            records,
            &mut SendAncillaryBuffer::default(),
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?)
    }

    fn shutdown(&self) {
        // Fails only when the connection is already gone.
        drop(self.stream.shutdown(Shutdown::Both));
    }

    fn socket(&self) -> Option<&Socket> {
        Some(self)
    }
}
