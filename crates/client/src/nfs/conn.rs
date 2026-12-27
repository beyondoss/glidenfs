//! The one TCP connection the client's calls share. Replies are matched to
//! calls by xid.
//!
//! It has no thread of its own: of those waiting for a reply one reads (it
//! owns the [`Reader`] meanwhile), leaves the others theirs, and passes the
//! reading on when it has its own. A connection that fails is failed for every
//! call on it, once, and the next send opens another: a reply of the old one
//! can never answer a call of the new.
//!
//! It fails when the reading thread gets no byte for the route's `stall`, when
//! a send makes no progress for as long, or when one call has waited the
//! client's patience for its reply. A slow call does not fail it while others
//! are answered: nothing is sent again on the connection it is on.
use super::rpc::{self, Cred, Route};
use crate::sync::lock;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{SendAncillaryBuffer, SendFlags, sendmsg},
};
use std::{
    collections::HashMap,
    io::{self, IoSlice},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, Thread},
    time::{Duration, Instant},
};

/// How often a sender that cannot read, because another does, looks again at
/// a socket that takes no more.
const LOOK_AGAIN: Duration = Duration::from_millis(5);

/// A call that got no reply.
#[derive(Debug)]
pub(super) struct Lost {
    /// Why.
    pub(super) error: io::Error,
    /// This is the first call told of this failure: it is counted and logged
    /// for it, and no other is.
    pub(super) first: bool,
}

/// The connection in use, opened when a send finds none.
pub(super) struct Channel {
    route: Route,
    patience: Duration,
    /// Connections tried.
    attempts: AtomicU64,
    current: Mutex<Current>,
}

#[derive(Default)]
struct Current {
    conn: Option<Arc<Conn>>,
    /// Why the last attempt got none.
    refused: Option<(io::ErrorKind, String)>,
}

impl Channel {
    pub(super) fn new(route: Route, patience: Duration) -> Self {
        Self {
            route,
            patience,
            attempts: AtomicU64::new(0),
            current: Mutex::default(),
        }
    }

    pub(super) fn server(&self) -> SocketAddr {
        self.route.server
    }

    /// Send one call of COMPOUND; `arguments` are its bytes.
    pub(super) fn send(&self, cred: &Cred, arguments: &[u8]) -> Result<Call, Lost> {
        // A connection that failed since it was picked took no byte of this
        // call: the next one does.
        if let Some(call) = Conn::send(&self.conn()?, cred, arguments)? {
            return Ok(call);
        }
        Conn::send(&self.conn()?, cred, arguments)?.ok_or_else(|| Lost {
            error: io::ErrorKind::NotConnected.into(),
            first: false,
        })
    }

    /// Give up the connection: what was sent on it is not waited for.
    pub(super) fn retire(&self, why: &'static str) {
        if let Some(conn) = lock(&self.current).conn.take() {
            let kind = io::ErrorKind::ConnectionAborted;
            lock(&conn.inbox).fail(&conn.stream, kind, why);
        }
    }

    /// The connection to send on. Those who waited while one of them failed
    /// to connect are told that failure, and do not each try again.
    fn conn(&self) -> Result<Arc<Conn>, Lost> {
        let before = self.attempts.load(Ordering::Acquire);
        let mut current = lock(&self.current);
        if let Some(conn) = current.conn.as_ref().filter(|conn| conn.usable()) {
            return Ok(Arc::clone(conn));
        }
        if self.attempts.load(Ordering::Acquire) != before
            && let Some((kind, why)) = &current.refused
        {
            let error = io::Error::new(*kind, why.clone());
            return Err(Lost {
                error,
                first: false,
            });
        }
        // A connection the peer closed stays with its calls, which may still
        // find their replies in it.
        current.conn = None;
        let opened = Conn::open(&self.route, self.patience);
        self.attempts.fetch_add(1, Ordering::Release);
        match opened {
            Ok(conn) => {
                current.refused = None;
                Ok(Arc::clone(current.conn.insert(Arc::new(conn))))
            }
            Err(error) => {
                current.refused = Some((error.kind(), error.to_string()));
                Err(Lost { error, first: true })
            }
        }
    }
}

/// The reading side of a connection: whoever holds it is the only one
/// reading.
struct Reader(Arc<TcpStream>);

impl Reader {
    fn record(&self) -> io::Result<Vec<u8>> {
        rpc::read_record(&mut &*self.0)
    }
}

/// Where a call stands.
enum Waiter {
    /// Sent, and nobody waits for it now.
    Sent,
    /// This thread waits for it while another reads.
    Parked(Thread),
    /// Its reply, not yet taken.
    Arrived(Vec<u8>),
    /// Its reply is not wanted.
    Abandoned,
}

struct Broken {
    kind: io::ErrorKind,
    why: String,
    /// A call has been told.
    told: bool,
}

struct Inbox {
    /// Absent while someone reads.
    reader: Option<Reader>,
    /// Every call sent whose reply was not taken, by xid.
    calls: HashMap<u32, Waiter>,
    broken: Option<Broken>,
}

impl Inbox {
    /// Fail the connection, once, and wake everyone who waits on it.
    fn fail(&mut self, stream: &TcpStream, kind: io::ErrorKind, why: impl Into<String>) {
        if self.broken.is_some() {
            return;
        }
        self.broken = Some(Broken {
            kind,
            why: why.into(),
            told: false,
        });
        // Wakes the reader. It fails only where the peer closed already.
        drop(stream.shutdown(Shutdown::Both));
        for waiter in self.calls.values() {
            if let Waiter::Parked(thread) = waiter {
                thread.unpark();
            }
        }
    }

    fn lost(&mut self) -> Option<Lost> {
        let broken = self.broken.as_mut()?;
        let first = !std::mem::replace(&mut broken.told, true);
        let error = io::Error::new(broken.kind, broken.why.clone());
        Some(Lost { error, first })
    }

    /// Put what was read where its call finds it.
    fn deliver(&mut self, stream: &TcpStream, read: io::Result<Vec<u8>>, stall: Duration) {
        let record = match read {
            Ok(record) => record,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let why = format!("no byte from the server for {stall:?}");
                return self.fail(stream, io::ErrorKind::TimedOut, why);
            }
            Err(e) => return self.fail(stream, e.kind(), e.to_string()),
        };
        let xid = record.first_chunk().map(|word| u32::from_be_bytes(*word));
        let Some((xid, waiter)) = xid.and_then(|xid| Some((xid, self.calls.get_mut(&xid)?))) else {
            let why = "a reply to no call that is out";
            return self.fail(stream, io::ErrorKind::InvalidData, why);
        };
        match waiter {
            Waiter::Abandoned => {
                self.calls.remove(&xid);
            }
            Waiter::Sent => *waiter = Waiter::Arrived(record),
            Waiter::Parked(thread) => {
                thread.unpark();
                *waiter = Waiter::Arrived(record);
            }
            Waiter::Arrived(_) => {
                let why = "two replies to one call";
                self.fail(stream, io::ErrorKind::InvalidData, why);
            }
        }
    }

    /// Wake one who waits, if nobody reads: called by whoever stops reading
    /// for good, so that no reply is left unread while someone waits for it.
    fn hand_on(&self) {
        if self.reader.is_none() {
            return;
        }
        let parked = self.calls.values().find_map(|waiter| match waiter {
            Waiter::Parked(thread) => Some(thread),
            _ => None,
        });
        if let Some(thread) = parked {
            thread.unpark();
        }
    }
}

pub(super) struct Conn {
    stream: Arc<TcpStream>,
    /// The next xid. Held for a whole record, so that records do not mix.
    writer: Mutex<u32>,
    inbox: Mutex<Inbox>,
    stall: Duration,
    patience: Duration,
}

impl Conn {
    fn open(route: &Route, patience: Duration) -> io::Result<Self> {
        let stream = Arc::new(rpc::dial(route)?);
        Ok(Self {
            inbox: Mutex::new(Inbox {
                reader: Some(Reader(Arc::clone(&stream))),
                calls: HashMap::new(),
                broken: None,
            }),
            stream,
            writer: Mutex::new(0),
            stall: route.stall,
            patience,
        })
    }

    /// Whether to send on it. A request sent after the peer closed would never
    /// arrive, yet count as one that may have run.
    fn usable(&self) -> bool {
        if lock(&self.inbox).broken.is_some() {
            return false;
        }
        let gone = PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR;
        match self.ready(PollFlags::RDHUP, Duration::ZERO) {
            Ok(now) => !now.intersects(gone),
            Err(_) => false,
        }
    }

    fn ready(&self, wanted: PollFlags, within: Duration) -> io::Result<PollFlags> {
        let within = Timespec::try_from(within).map_err(io::Error::other)?;
        let mut fds = [PollFd::new(&*self.stream, wanted)];
        match poll(&mut fds, Some(&within)) {
            Ok(_) => Ok(fds[0].revents()),
            Err(Errno::INTR) => Ok(PollFlags::empty()),
            Err(e) => Err(e.into()),
        }
    }

    /// Send one call. None: the connection had failed and no byte left.
    fn send(conn: &Arc<Self>, cred: &Cred, arguments: &[u8]) -> Result<Option<Call>, Lost> {
        let mut next = lock(&conn.writer);
        let xid = *next;
        *next = next.wrapping_add(1);
        let head = rpc::call_head(xid, cred, arguments.len())
            .map_err(|error| Lost { error, first: true })?;
        {
            let mut inbox = lock(&conn.inbox);
            if inbox.broken.is_some() {
                return Ok(None);
            }
            // Before a byte leaves: another may read the reply at once.
            inbox.calls.insert(xid, Waiter::Sent);
        }
        if let Err(e) = conn.write_record(&head, arguments) {
            // A record cut short breaks the stream for every call.
            let mut inbox = lock(&conn.inbox);
            inbox.fail(&conn.stream, e.kind(), e.to_string());
            inbox.calls.remove(&xid);
            return Err(inbox.lost().unwrap_or(Lost {
                error: e,
                first: false,
            }));
        }
        drop(next);
        Ok(Some(Call {
            conn: Arc::clone(conn),
            xid,
        }))
    }

    /// Write one record, head and arguments in one go without a copy.
    fn write_record(&self, head: &[u8], arguments: &[u8]) -> io::Result<()> {
        let mut both = [IoSlice::new(head), IoSlice::new(arguments)];
        let mut left = both.as_mut_slice();
        let mut moved = Instant::now();
        let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
        while !left.is_empty() {
            let mut control = SendAncillaryBuffer::default();
            match sendmsg(&*self.stream, left, &mut control, flags) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    IoSlice::advance_slices(&mut left, n);
                    moved = Instant::now();
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    if moved.elapsed() >= self.stall {
                        let why = format!("the server took no byte for {:?}", self.stall);
                        return Err(io::Error::new(io::ErrorKind::TimedOut, why));
                    }
                    if self.make_room()? {
                        moved = Instant::now();
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Wait until the socket takes more. A server whose replies cannot leave
    /// stops reading, so if nobody reads, read one here. True if one was read.
    fn make_room(&self) -> io::Result<bool> {
        let reader = {
            let mut inbox = lock(&self.inbox);
            if let Some(broken) = &inbox.broken {
                return Err(io::Error::new(broken.kind, broken.why.clone()));
            }
            inbox.reader.take()
        };
        let Some(reader) = reader else {
            self.ready(PollFlags::OUT, LOOK_AGAIN)?;
            return Ok(false);
        };
        let ready = self.ready(PollFlags::OUT | PollFlags::IN, self.stall);
        let arrived = ready
            .as_ref()
            .is_ok_and(|now| now.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR));
        let read = arrived.then(|| reader.record());
        let mut inbox = lock(&self.inbox);
        inbox.reader = Some(reader);
        if let Some(read) = read {
            inbox.deliver(&self.stream, read, self.stall);
        }
        inbox.hand_on();
        ready.map(|_| arrived)
    }
}

/// One call sent. Dropped untaken, its reply is read by whoever reads and
/// thrown away.
pub(super) struct Call {
    conn: Arc<Conn>,
    xid: u32,
}

impl Call {
    /// Wait for the reply, reading the connection if nobody else does.
    pub(super) fn receive(self) -> Result<Reply, Lost> {
        let conn = &self.conn;
        let deadline = Instant::now() + conn.patience;
        let mut inbox = lock(&conn.inbox);
        let record = loop {
            if let Some(Waiter::Arrived(record)) = inbox.calls.get_mut(&self.xid) {
                break Ok(std::mem::take(record));
            }
            if let Some(lost) = inbox.lost() {
                break Err(lost);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let why = format!("no reply to a call in {:?}", conn.patience);
                inbox.fail(&conn.stream, io::ErrorKind::TimedOut, why);
            } else if let Some(reader) = inbox.reader.take() {
                drop(inbox);
                let read = reader.record();
                inbox = lock(&conn.inbox);
                inbox.reader = Some(reader);
                inbox.deliver(&conn.stream, read, conn.stall);
            } else {
                inbox = self.park(inbox, left);
            }
        };
        inbox.calls.remove(&self.xid);
        inbox.hand_on();
        drop(inbox);
        record.and_then(|record| self.accept(record))
    }

    /// Sleep until the reply is here, the reading is this thread's to do, the
    /// connection failed, or `left` passed.
    fn park<'a>(
        &'a self,
        mut inbox: MutexGuard<'a, Inbox>,
        left: Duration,
    ) -> MutexGuard<'a, Inbox> {
        inbox
            .calls
            .insert(self.xid, Waiter::Parked(thread::current()));
        drop(inbox);
        // An unpark that comes before this is not lost.
        thread::park_timeout(left);
        let mut inbox = lock(&self.conn.inbox);
        if let Some(waiter @ Waiter::Parked(_)) = inbox.calls.get_mut(&self.xid) {
            *waiter = Waiter::Sent;
        }
        inbox
    }

    /// A reply the server's RPC layer refused fails the connection, as the
    /// call is then sent on another.
    fn accept(&self, record: Vec<u8>) -> Result<Reply, Lost> {
        match rpc::accepted(&record, self.xid) {
            Ok(body) => Ok(Reply {
                record,
                body,
                from: Arc::downgrade(&self.conn),
            }),
            Err(error) => {
                let mut inbox = lock(&self.conn.inbox);
                inbox.fail(&self.conn.stream, error.kind(), error.to_string());
                // Told here, with the refusal itself.
                drop(inbox.lost());
                Err(Lost { error, first: true })
            }
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        let mut inbox = lock(&self.conn.inbox);
        match inbox.calls.get_mut(&self.xid) {
            Some(Waiter::Arrived(_)) => {
                inbox.calls.remove(&self.xid);
            }
            Some(waiter) => *waiter = Waiter::Abandoned,
            // Taken.
            None => {}
        }
    }
}

/// A reply record.
pub(super) struct Reply {
    record: Vec<u8>,
    body: usize,
    from: Weak<Conn>,
}

impl Reply {
    pub(super) fn body(&self) -> &[u8] {
        self.record.get(self.body..).unwrap_or_default()
    }

    /// Send nothing more on the connection this came on: what it says makes
    /// another one necessary.
    pub(super) fn retire_connection(&self, why: &'static str) {
        if let Some(conn) = self.from.upgrade() {
            let kind = io::ErrorKind::ConnectionAborted;
            lock(&conn.inbox).fail(&conn.stream, kind, why);
        }
    }
}

#[cfg(test)]
mod tests;
