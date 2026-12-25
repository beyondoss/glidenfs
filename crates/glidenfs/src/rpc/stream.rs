//! One connection's two directions.
//!
//! The reader holds a [`ReadHalf`], which cannot write. Everything that goes
//! out goes through the one [`ReplyStream`]: replies from the reader and the
//! workers, and callbacks.
//!
//! **No thread waits to send.** [`ReplyStream::post`] queues a record. If
//! nobody is writing, the poster writes all that is queued in one vectored
//! write that never waits (`MSG_DONTWAIT`); posts that arrive meanwhile are
//! taken by the same writer. When the socket is full the stream is *stalled*,
//! and only the connection's own reader finishes it, in the `poll(2)` where
//! it also waits for requests. It writes again only when `poll` says the
//! socket has room (on Linux, a third of the send buffer), so a slow peer
//! costs a write per wakeup and no spinning. A client that does not read
//! holds its reader and its queued replies, never a worker.
//!
//! **The first failed send ends the connection** (RFC 5531 §11: a record's
//! fragments are contiguous). Part of a record may be on the stream, and a
//! peer would read whatever followed as the rest of it. So the stream is
//! marked dead, the socket is shut down without waiting for any writer, and
//! what was queued is dropped.
pub(crate) mod socket;

use super::ReplyFrame;
use crate::{
    buffers::{Buffer, Buffers, Share},
    limits::{CONNECTION_REPLIES, RECORD_DEADLINE, SMALL_RECORD},
    session::Bindings,
    sync::lock_io,
    wake::Wake,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use socket::Socket;
use std::io::BufRead as _;
use std::{
    collections::VecDeque,
    io::{self, IoSlice, Read},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Records one vectored write takes.
const BATCH: usize = 32;
/// How often a waiter without a wakeup descriptor, or waiting for buffers
/// other connections hold, looks again.
const LOOK_AGAIN: Duration = Duration::from_millis(10);

/// What a [`ReplyStream`] writes to.
pub(crate) trait Transport: Send + Sync {
    /// Write what is taken without waiting; `WouldBlock` if nothing is.
    fn write_now(&self, records: &[IoSlice<'_>]) -> io::Result<usize>;
    /// Close both directions.
    fn shutdown(&self);
    /// The socket to wait on; none for an in-memory transport, which never
    /// stalls.
    fn socket(&self) -> Option<&Socket> {
        None
    }
}

struct Outbox {
    /// Posted and not yet taken by the writer.
    posted: Vec<ReplyFrame>,
    /// The writer's part, here while no thread has it. Taking it is how a
    /// thread becomes the one writer.
    idle: Option<Batch>,
    /// The socket was full since this instant. Only the reader writes now.
    stalled: Option<Instant>,
    /// Records queued and requests running: the connection's charge.
    queued: usize,
    running: usize,
    /// The reader waits for the charge to fall.
    reader_waits: bool,
}

/// What one turn as the writer did.
struct Written {
    bytes: usize,
    /// It stopped at a full socket, so the reader has to finish.
    full: bool,
}

/// What the writer holds: the records being sent, and how far.
#[derive(Default)]
struct Batch {
    records: VecDeque<ReplyFrame>,
    /// Bytes of the first record already sent.
    sent: usize,
}

impl Outbox {
    /// When a stalled stream is given up: the send timeout without progress,
    /// or, however much it progresses, the deadline of the oldest reply that
    /// holds a large buffer.
    fn expiry(&self, limit: Option<Duration>) -> Option<Instant> {
        let since = self.stalled?;
        let queued = self.idle.iter().flat_map(|batch| &batch.records);
        let large = queued.chain(&self.posted).find_map(|record| record.send_by);
        [limit.map(|limit| since + limit), large]
            .into_iter()
            .flatten()
            .min()
    }

    /// Drop everything queued: the leases unpin and the buffers return.
    fn discard(&mut self, batch: &mut Batch) {
        *batch = Batch::default();
        self.posted.clear();
        self.queued = 0;
        self.stalled = None;
    }
}

pub(crate) struct ReplyStream<T> {
    transport: T,
    outbox: Mutex<Outbox>,
    /// The failure that ended the sends.
    failed: OnceLock<io::ErrorKind>,
    wake: Arc<Wake>,
    /// The large buffers this connection holds.
    share: Arc<Share>,
    /// How long a reply in a large buffer may take to leave.
    large_deadline: Duration,
}

/// A request running away from the reader, charged to its connection until
/// this drops.
pub(crate) struct Running<T: Transport> {
    replies: Arc<ReplyStream<T>>,
    /// Still counted in `Outbox::running`.
    counted: bool,
}

impl<T: Transport> Running<T> {
    /// What the connection's large buffers are charged to.
    pub(crate) fn share(&self) -> &Arc<Share> {
        self.replies.share()
    }

    /// The request is done: post its reply. It stops counting as running
    /// before any of the reply can reach the client, so a request the client
    /// sends on receiving it does not look like an overlap.
    pub(crate) fn answer(mut self, reply: ReplyFrame) {
        self.counted = false;
        self.replies.queue(reply, true);
    }
}

impl<T: Transport> Drop for Running<T> {
    fn drop(&mut self) {
        if self.counted {
            self.replies.uncount();
        }
    }
}

impl<T: Transport> ReplyStream<T> {
    pub(crate) fn new(transport: T) -> Self {
        Self {
            transport,
            outbox: Mutex::new(Outbox {
                posted: Vec::new(),
                idle: Some(Batch::default()),
                stalled: None,
                queued: 0,
                running: 0,
                reader_waits: false,
            }),
            failed: OnceLock::new(),
            wake: Arc::default(),
            share: Arc::default(),
            large_deadline: RECORD_DEADLINE,
        }
    }

    /// Close both directions, after the last send.
    pub(crate) fn close(&self) {
        self.transport.shutdown();
    }

    /// What wakes the reader, for callbacks to share.
    pub(crate) fn wake(&self) -> Arc<Wake> {
        Arc::clone(&self.wake)
    }

    /// The failure that ended this connection's sends, if any.
    pub(crate) fn failure(&self) -> io::Result<()> {
        self.failed.get().map_or(Ok(()), |&kind| Err(kind.into()))
    }

    /// Charge one request that is about to run elsewhere.
    pub(crate) fn start(self: &Arc<Self>) -> io::Result<Running<T>> {
        lock_io(&self.outbox)?.running += 1;
        Ok(Running {
            replies: Arc::clone(self),
            counted: true,
        })
    }

    /// The socket is full: only the home can finish the send.
    pub(super) fn stalled(&self) -> bool {
        // A poisoned outbox is reported by `lock_io` and fails the home too.
        lock_io(&self.outbox).is_ok_and(|outbox| outbox.stalled.is_some())
    }

    /// Whether [`ReplyStream::wait_for_room`] would return at once.
    pub(super) fn has_room(&self, buffers: &Buffers) -> io::Result<bool> {
        let charge = self.charge()?;
        Ok(charge < CONNECTION_REPLIES && !(charge != 0 && buffers.exhausted()))
    }

    /// Whether the peer is past its pre-authentication deadline for good.
    pub(super) fn authenticated(&self) -> io::Result<bool> {
        match self.transport.socket() {
            Some(socket) => Ok(socket.preauth_left()?.is_none()),
            None => Ok(true),
        }
    }

    /// Requests of this connection on workers now.
    pub(crate) fn running(&self) -> io::Result<usize> {
        Ok(lock_io(&self.outbox)?.running)
    }

    /// A running request ended with nothing to send.
    fn uncount(&self) {
        // A poisoned outbox is reported by `lock_io` and fails the reader too.
        if let Ok(mut outbox) = lock_io(&self.outbox) {
            outbox.running -= 1;
            if outbox.reader_waits {
                self.wake.notify();
            }
        }
    }

    /// Hand over one record. Never waits for the peer. A failed send ends
    /// the connection and is kept for [`ReplyStream::failure`].
    pub(crate) fn post(&self, record: ReplyFrame) {
        self.queue(record, false);
    }

    /// [`ReplyStream::post`], and with `finishes` the running request whose
    /// reply this is stops being counted, in the same step.
    fn queue(&self, mut record: ReplyFrame, finishes: bool) {
        // Under no lock of this stream: protecting a reply costs what it
        // carries. One that cannot be protected is dropped (RFC 2203
        // §5.3.3.4.1).
        if !record.protect() {
            drop(record);
            if finishes {
                self.uncount();
            }
            return;
        }
        record.mark();
        record.send_by = record
            .is_large()
            .then(|| Instant::now() + self.large_deadline);
        let Ok(mut outbox) = lock_io(&self.outbox) else {
            return self.fail(io::ErrorKind::Other);
        };
        if finishes {
            outbox.running -= 1;
        }
        if self.failed.get().is_some() {
            if outbox.reader_waits {
                self.wake.notify();
            }
            return;
        }
        outbox.posted.push(record);
        outbox.queued += 1;
        // Behind a full socket the reader takes it; with a writer at work,
        // the writer does.
        if outbox.stalled.is_some() {
            return;
        }
        let Some(batch) = outbox.idle.take() else {
            return;
        };
        drop(outbox);
        // The reader may be waiting for requests only: it has to start
        // waiting for room too.
        if self.write(batch).full {
            self.wake.notify();
        }
    }

    /// Be the writer until the queue is empty or the socket is full, then put
    /// `batch` back.
    fn write(&self, batch: Batch) -> Written {
        let mut written = Written {
            bytes: 0,
            full: false,
        };
        if let Err(e) = self.write_queued(batch, &mut written) {
            // A poisoned lock: the writer's part is gone, so is the stream.
            self.fail(e.kind());
        }
        written
    }

    fn write_queued(&self, mut batch: Batch, written: &mut Written) -> io::Result<()> {
        loop {
            {
                let mut outbox = lock_io(&self.outbox)?;
                batch.records.extend(outbox.posted.drain(..));
                if self.failed.get().is_some() {
                    outbox.discard(&mut batch);
                }
                if batch.records.is_empty() {
                    outbox.idle = Some(batch);
                    return Ok(());
                }
            }
            match self.write_once(&batch) {
                Ok(0) => self.fail(io::ErrorKind::WriteZero),
                Ok(sent) => {
                    written.bytes += sent;
                    self.sent(&mut batch, sent)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut outbox = lock_io(&self.outbox)?;
                    outbox.stalled = Some(Instant::now());
                    outbox.idle = Some(batch);
                    written.full = true;
                    return Ok(());
                }
                Err(e) => self.fail(e.kind()),
            }
        }
    }

    fn write_once(&self, batch: &Batch) -> io::Result<usize> {
        let mut slices: [IoSlice<'_>; BATCH] = std::array::from_fn(|_| IoSlice::new(&[]));
        let mut skip = batch.sent;
        let mut used = 0;
        for (slice, record) in slices.iter_mut().zip(&batch.records) {
            *slice = IoSlice::new(record.0.get(skip..).ok_or(io::ErrorKind::InvalidData)?);
            skip = 0;
            used += 1;
        }
        self.transport
            .write_now(slices.get(..used).ok_or(io::ErrorKind::InvalidData)?)
    }

    /// Drop the records `bytes` more bytes completed: their leases unpin and
    /// their buffers return.
    fn sent(&self, batch: &mut Batch, bytes: usize) -> io::Result<()> {
        batch.sent += bytes;
        let mut done = 0;
        while let Some(length) = batch.records.front().map(|r| r.0.len())
            && batch.sent >= length
        {
            batch.sent -= length;
            batch.records.pop_front();
            done += 1;
        }
        let mut outbox = lock_io(&self.outbox)?;
        outbox.queued -= done;
        if done != 0 && outbox.reader_waits {
            self.wake.notify();
        }
        Ok(())
    }

    /// The first error: dead, socket shut down, queue dropped. Waits for no
    /// writer: one at work finds the stream dead and drops what it holds.
    fn fail(&self, kind: io::ErrorKind) {
        let _first = self.failed.get_or_init(|| kind);
        self.transport.shutdown();
        if let Ok(mut outbox) = lock_io(&self.outbox)
            && let Some(mut batch) = outbox.idle.take()
        {
            outbox.discard(&mut batch);
            outbox.idle = Some(batch);
        }
        self.wake.notify();
    }

    /// Nothing runs and nothing is queued: no other thread will touch the
    /// stream until the reader hands one something.
    fn quiet(&self) -> io::Result<bool> {
        let outbox = lock_io(&self.outbox)?;
        Ok(outbox.queued == 0 && outbox.running == 0)
    }

    fn charge(&self) -> io::Result<usize> {
        let outbox = lock_io(&self.outbox)?;
        Ok(outbox.queued + outbox.running)
    }

    /// One wait of the reader: for a request if `input`, and always for room
    /// in a stalled socket and for wakeups. `true` if the socket can be read.
    /// Fails once a stall outlasts the send timeout or a large reply's
    /// deadline, at the pre-authentication deadline, and at `deadline`.
    fn wait(&self, input: bool, deadline: Option<Instant>) -> io::Result<bool> {
        self.failure()?;
        let Some(socket) = self.transport.socket() else {
            return Ok(input);
        };
        let now = Instant::now();
        let limit = socket.timeouts().1;
        let (stalled, stall) = {
            let outbox = lock_io(&self.outbox)?;
            (outbox.stalled.is_some(), outbox.expiry(limit))
        };
        let preauth = socket.preauth_left()?.map(|left| now + left);
        let until = [deadline, stall, preauth].into_iter().flatten().min();
        let mut timeout = until.map(|until| until.saturating_duration_since(now));
        let mut events = PollFlags::empty();
        events.set(PollFlags::IN, input);
        events.set(PollFlags::OUT, stalled);
        // A hung-up socket is always "ready": leave it out when nothing is
        // asked of it.
        let skip = usize::from(events.is_empty());
        let ready = match self.wake.fd() {
            Some(wake) => {
                let mut fds = [
                    PollFd::from_borrowed_fd(socket.descriptor(), events),
                    PollFd::new(wake, PollFlags::IN),
                ];
                wait_for(fds.get_mut(skip..).ok_or(io::ErrorKind::Other)?, timeout)?;
                let [stream, wake] = fds;
                if !wake.revents().is_empty() {
                    self.wake.drain()?;
                }
                stream.revents()
            }
            None => {
                timeout = Some(timeout.map_or(LOOK_AGAIN, |t| t.min(LOOK_AGAIN)));
                let mut fds = [PollFd::from_borrowed_fd(socket.descriptor(), events)];
                wait_for(fds.get_mut(skip..).ok_or(io::ErrorKind::Other)?, timeout)?;
                let [stream] = fds;
                stream.revents()
            }
        };
        if ready.intersects(PollFlags::OUT | PollFlags::HUP | PollFlags::ERR) {
            self.resume()?;
        }
        let readable = input && ready.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
        if !readable && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.expire_stall(socket)?;
        Ok(readable)
    }

    /// Try a stalled socket again. Only the reader comes here, so it wakes
    /// nobody: a wakeup of its own would end its next `poll` at once, and
    /// with the socket still full it would write and wake itself forever.
    fn resume(&self) -> io::Result<()> {
        let mut outbox = lock_io(&self.outbox)?;
        let Some(since) = outbox.stalled else {
            return Ok(());
        };
        let Some(batch) = outbox.idle.take() else {
            return Ok(());
        };
        outbox.stalled = None;
        drop(outbox);
        // A socket that took nothing has been stalled all along.
        if self.write(batch).bytes == 0 {
            let mut outbox = lock_io(&self.outbox)?;
            if outbox.stalled.is_some() {
                outbox.stalled = Some(since);
            }
        }
        Ok(())
    }

    fn expire_stall(&self, socket: &Socket) -> io::Result<()> {
        let limit = socket.timeouts().1;
        let expired = || -> io::Result<bool> {
            let expiry = lock_io(&self.outbox)?.expiry(limit);
            Ok(expiry.is_some_and(|at| Instant::now() >= at))
        };
        if expired()? {
            // One last try: the peer may have made room, less than `poll`
            // reports, which is progress all the same.
            self.resume()?;
            if expired()? {
                self.fail(io::ErrorKind::WouldBlock);
            }
        }
        self.failure()
    }

    /// Wait until nothing runs and everything posted has gone out, or the
    /// stream is dead and nothing runs.
    pub(crate) fn finish(&self) -> io::Result<()> {
        loop {
            {
                let mut outbox = lock_io(&self.outbox)?;
                if outbox.queued == 0 && outbox.running == 0 {
                    return Ok(());
                }
                outbox.reader_waits = true;
            }
            if self.failure().is_ok() {
                // Whatever ends the wait ends the sends; running requests
                // still finish.
                if let Err(e) = self.wait(false, None) {
                    self.fail(e.kind());
                }
            } else {
                std::thread::sleep(LOOK_AGAIN);
            }
        }
    }

    /// What this connection's large buffers are charged to.
    pub(crate) fn share(&self) -> &Arc<Share> {
        &self.share
    }

    /// Make `record` a large buffer, waiting while the connection holds its
    /// share or the export's are all lent: the reader takes no more of the
    /// stream meanwhile, and keeps sending its queued replies.
    pub(crate) fn wait_for_large(&self, record: &mut Buffer, stop: &AtomicBool) -> io::Result<()> {
        while !record.enlarge(&self.share) {
            if stop.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            // Other connections return buffers without waking this one.
            match self.wait(false, Some(Instant::now() + LOOK_AGAIN)) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.failure()?,
                other => drop(other?),
            }
        }
        Ok(())
    }

    /// The connection's budget (R5): wait while it has its limit of requests
    /// and replies outstanding, or the export has lent its buffers.
    pub(crate) fn wait_for_room(&self, buffers: &Buffers) -> io::Result<()> {
        loop {
            let charge = self.charge()?;
            let starved = charge != 0 && buffers.exhausted();
            if charge < CONNECTION_REPLIES && !starved {
                lock_io(&self.outbox)?.reader_waits = false;
                return Ok(());
            }
            lock_io(&self.outbox)?.reader_waits = true;
            // Other connections return buffers without waking this one.
            let deadline = starved.then(|| Instant::now() + LOOK_AGAIN);
            match self.wait(false, deadline) {
                Err(e) if starved && e.kind() == io::ErrorKind::WouldBlock => self.failure()?,
                other => drop(other?),
            }
        }
    }
}

fn wait_for(fds: &mut [PollFd<'_>], timeout: Option<Duration>) -> io::Result<()> {
    let timeout = timeout
        .map(Timespec::try_from)
        .transpose()
        // discard: TryFromIntError carries no information; the size is the caller's
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    match poll(fds, timeout.as_ref()) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Reading that can be bounded in total, not only for each read.
pub(crate) trait Deadlined: Read {
    /// Reads fail `TimedOut` once they would wait past `deadline`; `None`
    /// leaves only the idle timeout.
    fn read_by(&mut self, deadline: Option<Instant>);
}

impl Deadlined for io::BufReader<ReadHalf> {
    fn read_by(&mut self, deadline: Option<Instant>) {
        self.get_mut().record_by = deadline;
    }
}

#[cfg(test)]
impl Deadlined for &[u8] {
    fn read_by(&mut self, _: Option<Instant>) {}
}

/// What the RPC layer reads records from.
pub(crate) trait Inbound: Deadlined {
    /// Wait until a record can be read; `false` to send callbacks first.
    fn next_record(&mut self, bindings: &Bindings) -> io::Result<bool>;
    /// Bytes of the stream that have already arrived behind the last record.
    fn backlog(&self) -> usize;
    /// Whether the peer is still inside its pre-authentication deadline.
    fn unauthenticated(&self) -> io::Result<bool> {
        Ok(false)
    }
}

/// The reading side of a connection. It has no way to write.
pub(crate) struct ReadHalf {
    socket: Arc<Socket>,
    replies: Arc<ReplyStream<Arc<Socket>>>,
    /// When the record being read must be whole.
    record_by: Option<Instant>,
}

/// The one socket of a connection, split into what reads it and what writes it.
pub(crate) fn split(socket: Arc<Socket>) -> (ReadHalf, Arc<ReplyStream<Arc<Socket>>>) {
    let replies = ReplyStream::new(Arc::clone(&socket));
    join(socket, replies)
}

/// [`split`] with a shorter deadline for large replies than a test can wait.
#[cfg(test)]
pub(crate) fn split_with_large_deadline(
    socket: Arc<Socket>,
    deadline: Duration,
) -> (ReadHalf, Arc<ReplyStream<Arc<Socket>>>) {
    let mut replies = ReplyStream::new(Arc::clone(&socket));
    replies.large_deadline = deadline;
    join(socket, replies)
}

/// [`split`] under descriptor pressure: no eventfd can be made.
#[cfg(test)]
pub(crate) fn split_without_wake_descriptor(
    socket: Arc<Socket>,
) -> (ReadHalf, Arc<ReplyStream<Arc<Socket>>>) {
    let mut replies = ReplyStream::new(Arc::clone(&socket));
    replies.wake = Arc::new(Wake::without_descriptor());
    join(socket, replies)
}

fn join(
    socket: Arc<Socket>,
    replies: ReplyStream<Arc<Socket>>,
) -> (ReadHalf, Arc<ReplyStream<Arc<Socket>>>) {
    let replies = Arc::new(replies);
    let read = ReadHalf {
        socket,
        replies: Arc::clone(&replies),
        record_by: None,
    };
    (read, replies)
}

/// What of the next record has arrived.
pub(super) enum Arrived {
    Nothing,
    /// Some of it, or more than a small buffer takes, or in fragments.
    Part,
    /// All of one small record: reading it waits for nobody.
    Record,
}

/// What of the next record can be read without waiting for the peer.
pub(super) fn arrived(input: &mut io::BufReader<ReadHalf>) -> io::Result<Arrived> {
    if input.buffer().is_empty() {
        if input.get_ref().socket.arrived() == 0 {
            return Ok(Arrived::Nothing);
        }
        // Something is there, so this read returns at once.
        input.fill_buf()?;
    }
    let Some(mark) = input.buffer().first_chunk::<4>() else {
        return Ok(Arrived::Part);
    };
    let mark = u32::from_be_bytes(*mark);
    let body = (mark & !super::LAST) as usize;
    let whole = body.saturating_add(4);
    let last = mark & super::LAST != 0;
    let here = input.buffer().len();
    if !last || body > SMALL_RECORD {
        return Ok(Arrived::Part);
    }
    if here >= whole || here + input.get_ref().socket.arrived() >= whole {
        return Ok(Arrived::Record);
    }
    Ok(Arrived::Part)
}

/// What ends the reader of a peer that sent nothing for the idle timeout: the
/// server's own decision, not a failure of the connection.
#[derive(Debug)]
pub(crate) struct Idle(pub(super) Duration);

impl std::fmt::Display for Idle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "closed an idle connection: nothing received for {:?}",
            self.0
        )
    }
}

impl std::error::Error for Idle {}

/// What ends the reader of a peer whose record did not arrive in time.
#[derive(Debug)]
pub(crate) struct Late;

impl std::fmt::Display for Late {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "closed a connection: a record was not whole within {RECORD_DEADLINE:?}"
        )
    }
}

impl std::error::Error for Late {}

impl ReadHalf {
    /// `error` of a wait while reading, named [`Late`] if it is the record's
    /// deadline, else as [`ReadHalf::name_idle`] does.
    fn name_expiry(&self, error: io::Error) -> io::Error {
        let late = self.record_by.is_some_and(|by| Instant::now() >= by);
        if late && error.kind() == io::ErrorKind::WouldBlock && self.replies.failure().is_ok() {
            io::Error::new(io::ErrorKind::TimedOut, Late)
        } else {
            self.name_idle(error)
        }
    }

    /// `error` of a read or a wait for one, named [`Idle`] if it is the idle
    /// timeout: the other way to run out of time, a send that makes no
    /// progress, has failed the stream.
    fn name_idle(&self, error: io::Error) -> io::Error {
        match self.socket.timeouts().0 {
            Some(limit)
                if error.kind() == io::ErrorKind::WouldBlock && self.replies.failure().is_ok() =>
            {
                io::Error::new(io::ErrorKind::WouldBlock, Idle(limit))
            }
            _ => error,
        }
    }

    /// What wakes this reader.
    #[cfg(test)]
    pub(crate) fn wake(&self) -> Arc<Wake> {
        self.replies.wake()
    }

    fn idle_deadline(&self) -> Option<Instant> {
        self.socket.timeouts().0.map(|idle| Instant::now() + idle)
    }
}

impl Read for ReadHalf {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A blocking read knows only the idle timeout, which every byte
        // restarts: under a record's deadline the wait is a `poll`.
        // Taken first: a read that is interrupted goes on with what is left.
        let idle = self.idle_deadline();
        if self.record_by.is_none() && self.replies.quiet()? {
            match self.socket.read_blocking(buf) {
                // A stopped and continued (or frozen, or traced) process
                // gets EINTR from a read with a timeout, SA_RESTART or not
                // (signal(7)). The `poll` below finishes it.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
                done => return done.map_err(|e| self.name_idle(e)),
            }
        }
        let deadline = [idle, self.record_by].into_iter().flatten().min();
        loop {
            match self.socket.read_now(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
            self.replies
                .wait(true, deadline)
                .map_err(|e| self.name_expiry(e))?;
        }
    }
}

impl Inbound for io::BufReader<ReadHalf> {
    fn next_record(&mut self, bindings: &Bindings) -> io::Result<bool> {
        if !self.buffer().is_empty() {
            return Ok(true);
        }
        // With nothing else to watch, the read itself does the waiting.
        if self.get_ref().replies.quiet()? && !bindings.back.carries() {
            // An end of stream is for the record's reader to see.
            self.fill_buf()?;
            return Ok(true);
        }
        let half = self.get_ref();
        let deadline = half.idle_deadline();
        while !bindings.back.pending() {
            if half
                .replies
                .wait(true, deadline)
                .map_err(|e| half.name_idle(e))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn backlog(&self) -> usize {
        self.buffer().len() + self.get_ref().socket.arrived()
    }
}

#[cfg(test)]
impl Inbound for &[u8] {
    fn next_record(&mut self, _: &Bindings) -> io::Result<bool> {
        Ok(true)
    }

    fn backlog(&self) -> usize {
        self.len()
    }
}

/// An in-memory transport: it takes all it is given, or fails.
#[cfg(test)]
pub(crate) struct Memory<W>(pub(crate) Mutex<W>);

#[cfg(test)]
impl<W: io::Write + Send> Transport for Memory<W> {
    fn write_now(&self, records: &[IoSlice<'_>]) -> io::Result<usize> {
        let first = records.first().ok_or(io::ErrorKind::InvalidInput)?;
        lock_io(&self.0)?.write(first)
    }

    fn shutdown(&self) {}
}
