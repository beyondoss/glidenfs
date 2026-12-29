//! One connection's two directions.
//!
//! Everything that goes out goes through the one [`ReplyStream`]: replies
//! from whichever thread ran the request, and callbacks.
//!
//! **No thread waits to send.** [`ReplyStream::post`] queues a record. If
//! nobody is writing, the poster writes all that is queued in one vectored
//! write that never waits (`MSG_DONTWAIT`); posts that arrive meanwhile are
//! taken by the same writer. When the socket is full the stream is *stalled*
//! and wakes its connection, which the event loop arms for room
//! (`EPOLLOUT`); whoever is woken then writes on (on Linux there is room at a
//! third of the send buffer), so a slow peer costs a write per wakeup and no
//! spinning. A client that does not read holds its queued replies, never a
//! thread.
//!
//! Reading is not here: [`super::conn`] has the connection's reading side.
//!
//! **The first failed send ends the connection** (RFC 5531 §11: a record's
//! fragments are contiguous). Part of a record may be on the stream, and a
//! peer would read whatever followed as the rest of it. So the stream is
//! marked dead, the socket is shut down without waiting for any writer, and
//! what was queued is dropped.
pub(crate) mod socket;

use super::ReplyFrame;
use crate::rpc::after;
use crate::{
    buffers::{Buffers, Share},
    limits::{CONNECTION_REPLIES, RECORD_DEADLINE},
    sync::{Rank, Ranked, lock_io},
    wake::Wake,
};
use std::{
    collections::VecDeque,
    io::{self, IoSlice},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

/// Records one vectored write takes.
const BATCH: usize = 32;

/// What was queued and not yet sent, as the next instance sends it.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedStream {
    records: Vec<Vec<u8>>,
    /// Bytes of the first that have left.
    sent: usize,
}

/// What a [`ReplyStream`] writes to.
pub(crate) trait Transport: Send + Sync {
    /// Write what is taken without waiting; `WouldBlock` if nothing is.
    fn write_now(&self, records: &[IoSlice<'_>]) -> io::Result<usize>;
    /// Close both directions.
    fn shutdown(&self);
}

struct Outbox {
    /// Posted and not yet taken by the writer.
    posted: Vec<ReplyFrame>,
    /// The writer's part, here while no thread has it. Taking it is how a
    /// thread becomes the one writer.
    idle: Option<Batch>,
    /// The socket was full since this instant. Only a wakeup for room writes
    /// now.
    stalled: Option<Instant>,
    /// Records queued and requests running: the connection's charge.
    queued: usize,
    running: usize,
    /// The connection is to be woken when the charge falls.
    reader_waits: bool,
}

/// What one turn as the writer did.
struct Written {
    bytes: usize,
    /// It stopped at a full socket, so the connection has to be armed.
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
        [limit.map(|limit| after(since, limit)), large]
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
    outbox: Ranked<Outbox>,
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
            outbox: Ranked::new(
                Rank::Outbox,
                Outbox {
                    posted: Vec::new(),
                    idle: Some(Batch::default()),
                    stalled: None,
                    queued: 0,
                    running: 0,
                    reader_waits: false,
                },
            ),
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

    /// What is queued. Nothing runs and nobody writes: the loop is still.
    pub(crate) fn carry(&self) -> io::Result<CarriedStream> {
        let outbox = lock_io(&self.outbox)?;
        let Some(batch) = outbox.idle.as_ref().filter(|_| outbox.running == 0) else {
            return Err(io::Error::other("a connection is still being written"));
        };
        let records = batch.records.iter().chain(&outbox.posted);
        Ok(CarriedStream {
            records: records.map(|r| r.0.clone()).collect(),
            sent: batch.sent,
        })
    }

    /// Queue what [`ReplyStream::carry`] took, as a stalled stream: the socket
    /// is armed for room, and what had left is not sent again.
    pub(crate) fn restore(&self, carried: CarriedStream, buffers: &Arc<Buffers>) -> io::Result<()> {
        if carried.records.is_empty() {
            return Ok(());
        }
        let mut batch = Batch {
            records: VecDeque::new(),
            sent: carried.sent,
        };
        for bytes in carried.records {
            let mut frame = ReplyFrame::new(buffers.take());
            if bytes.len() > crate::limits::SMALL_RECORD {
                if !frame.enlarge(&self.share) {
                    return Err(io::Error::other("no large buffer for a carried reply"));
                }
                frame.send_by = Some(after(Instant::now(), self.large_deadline));
            }
            frame.0.clear();
            frame.0.extend_from_slice(&bytes);
            batch.records.push_back(frame);
        }
        let mut outbox = lock_io(&self.outbox)?;
        outbox.queued = batch.records.len();
        outbox.stalled = Some(Instant::now());
        outbox.idle = Some(batch);
        Ok(())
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
        let mut outbox = lock_io(&self.outbox)?;
        outbox.running = outbox.running.saturating_add(1);
        Ok(Running {
            replies: Arc::clone(self),
            counted: true,
        })
    }

    /// The socket is full: the send goes on when it has room.
    pub(crate) fn stalled(&self) -> bool {
        // A poisoned outbox is reported by `lock_io` and fails the home too.
        lock_io(&self.outbox).is_ok_and(|outbox| outbox.stalled.is_some())
    }

    /// The connection's budget (R5): whether it may take another request. If
    /// it has its limit of requests and replies outstanding, or the export has
    /// lent its buffers, it is woken when one of its own ends; `Starved`
    /// means other connections hold the buffers, which does not wake it.
    pub(super) fn room(&self, buffers: &Buffers) -> io::Result<Room> {
        let mut outbox = lock_io(&self.outbox)?;
        let charge = outbox.queued.saturating_add(outbox.running);
        let starved = charge != 0 && buffers.exhausted();
        outbox.reader_waits = charge >= CONNECTION_REPLIES || starved;
        Ok(match () {
            () if starved => Room::Starved,
            () if charge >= CONNECTION_REPLIES => Room::Full,
            () => Room::Free,
        })
    }

    /// Nothing runs and nothing is queued; if not, the connection is woken
    /// when that changes.
    pub(super) fn drained(&self) -> io::Result<bool> {
        let mut outbox = lock_io(&self.outbox)?;
        let drained = outbox.running == 0 && (outbox.queued == 0 || self.failed.get().is_some());
        outbox.reader_waits = !drained;
        Ok(drained)
    }

    /// Requests of this connection on workers now.
    pub(crate) fn running(&self) -> io::Result<usize> {
        Ok(lock_io(&self.outbox)?.running)
    }

    /// A running request ended with nothing to send.
    fn uncount(&self) {
        // A poisoned outbox is reported by `lock_io` and fails the reader too.
        if let Ok(mut outbox) = lock_io(&self.outbox) {
            outbox.running = outbox.running.saturating_sub(1);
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
        record.mark();
        record.send_by = record
            .is_large()
            .then(|| after(Instant::now(), self.large_deadline));
        let Ok(mut outbox) = lock_io(&self.outbox) else {
            return self.fail(io::ErrorKind::Other);
        };
        if finishes {
            outbox.running = outbox.running.saturating_sub(1);
        }
        if self.failed.get().is_some() {
            if outbox.reader_waits {
                self.wake.notify();
            }
            return;
        }
        outbox.posted.push(record);
        outbox.queued = outbox.queued.saturating_add(1);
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
                    written.bytes = written.bytes.saturating_add(sent);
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
        let mut used = 0_usize;
        for (slice, record) in slices.iter_mut().zip(&batch.records) {
            *slice = IoSlice::new(record.0.get(skip..).ok_or(io::ErrorKind::InvalidData)?);
            skip = 0;
            used = used.saturating_add(1);
        }
        self.transport
            .write_now(slices.get(..used).ok_or(io::ErrorKind::InvalidData)?)
    }

    /// Drop the records `bytes` more bytes completed: their leases unpin and
    /// their buffers return.
    fn sent(&self, batch: &mut Batch, bytes: usize) -> io::Result<()> {
        batch.sent = batch.sent.saturating_add(bytes);
        let mut done = 0_usize;
        while let Some(length) = batch.records.front().map(|r| r.0.len())
            && batch.sent >= length
        {
            batch.sent = batch.sent.saturating_sub(length);
            batch.records.pop_front();
            done = done.saturating_add(1);
        }
        let mut outbox = lock_io(&self.outbox)?;
        outbox.queued = outbox.queued.saturating_sub(done);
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

    /// The socket may have room again: try it. Only the thread that has the
    /// connection comes here, so it wakes nobody: a wakeup of its own would
    /// only send it round again while the socket is still full.
    pub(crate) fn resume(&self) -> io::Result<()> {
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

    /// When a stalled stream is given up, under a send timeout of `limit`.
    pub(super) fn expiry(&self, limit: Option<Duration>) -> io::Result<Option<Instant>> {
        Ok(lock_io(&self.outbox)?.expiry(limit))
    }

    /// Fail a stream stalled past its [`ReplyStream::expiry`].
    pub(crate) fn expire(&self, limit: Option<Duration>) -> io::Result<()> {
        let expired = || -> io::Result<bool> {
            Ok(self.expiry(limit)?.is_some_and(|at| Instant::now() >= at))
        };
        if expired()? {
            // One last try: the peer may have made room, less than the
            // kernel reports, which is progress all the same.
            self.resume()?;
            if expired()? {
                self.fail(io::ErrorKind::WouldBlock);
            }
        }
        self.failure()
    }

    /// What this connection's large buffers are charged to.
    pub(crate) fn share(&self) -> &Arc<Share> {
        &self.share
    }
}

/// What [`ReplyStream::room`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Room {
    Free,
    /// Until one of this connection's own requests or replies ends.
    Full,
    /// Until another connection returns a buffer.
    Starved,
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

/// [`ReplyStream::new`] with a shorter deadline for large replies than a
/// test can wait.
#[cfg(test)]
pub(crate) fn with_large_deadline<T: Transport>(
    transport: T,
    deadline: Duration,
) -> ReplyStream<T> {
    let mut replies = ReplyStream::new(transport);
    replies.large_deadline = deadline;
    replies
}

/// An in-memory transport: it takes all it is given, or fails.
#[cfg(test)]
pub(crate) struct Memory<W>(pub(crate) std::sync::Mutex<W>);

#[cfg(test)]
impl<W: io::Write + Send> Transport for Memory<W> {
    fn write_now(&self, records: &[IoSlice<'_>]) -> io::Result<usize> {
        let first = records.first().ok_or(io::ErrorKind::InvalidInput)?;
        lock_io(&self.0)?.write(first)
    }

    fn shutdown(&self) {}
}
