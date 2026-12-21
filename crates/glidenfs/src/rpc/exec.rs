//! Running the operations of one connection's COMPOUNDs on other threads.
//!
//! The reader of a connection admits every request itself (SEQUENCE has taken
//! the slot, so a retry answers DELAY), then offers the rest to [`Exec`]. Three
//! outcomes, in this order, and never a queue:
//!
//! 1. a parked worker of this connection takes it,
//! 2. a new worker is spawned, below [`PER_CONNECTION`] threads,
//! 3. the reader runs it itself, as it did before there were workers.
//!
//! Each of the first two needs a permit from the export's [`Share`] of the
//! process-wide executor pool; without one the reader runs the request. A
//! permit is held while the operations run and not while the reply is written,
//! so a client that stops reading holds up its own connection's threads, never
//! another export's permits. Waiting requests do not exist: a job is handed
//! over only when a worker is already parked for it, so the buffered work is at
//! most the number of parked workers, each of which holds one record.
//!
//! The bound this enforces, per export: requests executing at once are at most
//! the connections (each reader runs one inline) plus the executor ceiling
//! (`server::admission::WORKERS`); per connection at most
//! `1 + PER_CONNECTION` threads exist, whether they execute or write.
use super::{ReplyFrame, Wire};
use crate::{
    nfs::Admitted,
    pool::{Permit, Share},
    server::Export,
    sync::lock_io,
};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Condvar, Mutex, atomic::AtomicBool},
    thread,
    time::Duration,
};

/// Worker threads one connection may have: the largest fore-channel slot
/// grant (`session::space`), since a client has no more requests in flight.
pub(crate) const PER_CONNECTION: usize = 32;

/// What a worker thread is called.
pub(crate) const WORKER_NAME: &str = "nfs-worker";

/// A worker with no job leaves after this long. The next request spawns one.
const PARK: Duration = Duration::from_secs(1);

/// A request the reader has admitted, with the record it came in and the
/// reply so far, and the executor permit it holds while it runs.
pub(super) struct Job {
    admitted: Admitted,
    record: Vec<u8>,
    frame: ReplyFrame,
    permit: Option<Permit>,
}

impl Job {
    pub(super) fn new(admitted: Admitted, record: Vec<u8>, frame: ReplyFrame) -> Self {
        Self {
            admitted,
            record,
            frame,
            permit: None,
        }
    }
}

/// The buffers one request used, ready for the next.
pub(super) type Buffers = (Vec<u8>, ReplyFrame);

#[derive(Default)]
struct State {
    /// Jobs handed to a worker that is parked and has not woken yet. Never
    /// longer than `parked`, except for the one job a spawn is about to take.
    queue: VecDeque<Box<Job>>,
    parked: usize,
    workers: usize,
    closed: bool,
    spare: Vec<Buffers>,
}

#[derive(Default)]
struct Lane {
    state: Mutex<State>,
    wake: Condvar,
    /// Requests offered to [`Exec::submit`], for tests.
    #[cfg(test)]
    submitted: std::sync::atomic::AtomicUsize,
}

pub(super) struct Exec<'scope, 'env, W> {
    scope: &'scope thread::Scope<'scope, 'env>,
    export: &'env Export,
    wire: &'env Wire<'env, W>,
    stop: &'env AtomicBool,
    share: Option<&'env Share>,
    lane: &'env Lane,
}

/// Owns the lane's state for one connection and ends its workers when the
/// connection's reader leaves, however it leaves.
pub(super) struct Workers {
    lane: Lane,
}

impl Workers {
    pub(super) fn new() -> Self {
        Self {
            lane: Lane::default(),
        }
    }
}

/// Closes the lane when the reader leaves, however it leaves, so the scope
/// that owns the workers can end.
pub(super) struct Closing<'a>(pub(super) &'a Workers);

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = lock_io(&self.0.lane.state) {
            state.closed = true;
        }
        self.0.lane.wake.notify_all();
    }
}

impl<'scope, 'env, W: Write + Send> Exec<'scope, 'env, W> {
    pub(super) fn new(
        scope: &'scope thread::Scope<'scope, 'env>,
        workers: &'env Workers,
        export: &'env Export,
        wire: &'env Wire<'env, W>,
        stop: &'env AtomicBool,
        share: Option<&'env Share>,
    ) -> Self {
        Self {
            scope,
            export,
            wire,
            stop,
            share,
            lane: &workers.lane,
        }
    }

    pub(super) fn export(&self) -> &'env Export {
        self.export
    }

    pub(super) fn stop(&self) -> &'env AtomicBool {
        self.stop
    }

    /// The socket's write side.
    pub(super) fn wire(&self) -> &'env Wire<'env, W> {
        self.wire
    }

    /// Write one reply now, on this thread.
    pub(super) fn send(&self, frame: &mut ReplyFrame) -> io::Result<()> {
        send(self.wire, frame)
    }

    /// The error that ended this connection's writes, if any.
    pub(super) fn failure(&self) -> io::Result<()> {
        self.wire.failure()
    }

    /// Buffers for the next record: recycled when a worker returned some.
    pub(super) fn spare(&self) -> Buffers {
        lock_io(&self.lane.state)
            .ok()
            .and_then(|mut state| state.spare.pop())
            .unwrap_or_default()
    }

    /// Hand `job` to a parked worker or a new one; the job back when neither
    /// exists, for the reader to run.
    pub(super) fn submit(&self, mut job: Box<Job>) -> Result<(), Box<Job>> {
        #[cfg(test)]
        self.lane
            .submitted
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(permit) = self.share.and_then(Share::acquire) else {
            return Err(job);
        };
        job.permit = Some(permit);
        let Ok(mut state) = lock_io(&self.lane.state) else {
            job.permit = None;
            return Err(job);
        };
        if state.closed {
            job.permit = None;
            return Err(job);
        }
        let handoff = state.queue.len() < state.parked;
        if !handoff && state.workers >= PER_CONNECTION {
            drop(state);
            job.permit = None;
            return Err(job);
        }
        state.queue.push_back(job);
        if handoff {
            drop(state);
            self.lane.wake.notify_one();
            return Ok(());
        }
        state.workers += 1;
        drop(state);
        let (export, wire, stop, lane) = (self.export, self.wire, self.stop, self.lane);
        let spawned = thread::Builder::new()
            .name(WORKER_NAME.into())
            .spawn_scoped(self.scope, move || work(export, wire, stop, lane));
        if let Err(e) = spawned {
            crate::report::report(format_args!("connection worker: {e}"));
            if let Ok(mut state) = lock_io(&self.lane.state) {
                state.workers -= 1;
                // Ours is the newest job, unless a parked worker took it.
                if let Some(mut job) = state.queue.pop_back() {
                    job.permit = None;
                    return Err(job);
                }
            }
        }
        Ok(())
    }

    /// How many requests the reader offered for execution elsewhere.
    #[cfg(all(test, feature = "krb5i"))]
    pub(super) fn submitted(&self) -> usize {
        self.lane
            .submitted
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Run `job` here, on the reader.
    pub(super) fn run(&self, job: Job) -> Buffers {
        serve(job, self.export, self.wire)
    }
}

/// One worker thread: serve jobs until none comes for [`PARK`] or the
/// connection closes.
fn work<W: Write>(export: &Export, wire: &Wire<'_, W>, stop: &AtomicBool, lane: &Lane) {
    let _panic = crate::server::StopOnPanic(stop);
    while let Some(job) = next(lane) {
        let buffers = serve(*job, export, wire);
        if let Ok(mut state) = lock_io(&lane.state)
            && state.spare.len() < PER_CONNECTION
        {
            state.spare.push(buffers);
        }
    }
}

/// The next job, waiting up to [`PARK`]; `None` when the worker should go.
fn next(lane: &Lane) -> Option<Box<Job>> {
    let mut state = lock_io(&lane.state).ok()?;
    loop {
        if let Some(job) = state.queue.pop_front() {
            return Some(job);
        }
        if state.closed {
            state.workers -= 1;
            return None;
        }
        state.parked += 1;
        let (guard, timeout) = lane.wake.wait_timeout(state, PARK).ok()?;
        state = guard;
        state.parked -= 1;
        if timeout.timed_out() && state.queue.is_empty() {
            state.workers -= 1;
            return None;
        }
    }
}

/// Write one reply. Its lease pin drops once the write is over, and not
/// before (RFC 8881 §8.3: renewal is by completed requests).
fn send<W: Write>(wire: &Wire<'_, W>, frame: &mut ReplyFrame) -> io::Result<()> {
    let sent = wire.send(frame);
    frame.hold(None);
    sent
}

/// Execute the rest of an admitted COMPOUND, give its permit back, send the
/// reply.
fn serve<W: Write>(job: Job, export: &Export, wire: &Wire<'_, W>) -> Buffers {
    let Job {
        admitted,
        record,
        mut frame,
        permit,
    } = job;
    if admitted.run(&record, &mut frame, export, None).is_err() {
        frame.garbage_args();
    }
    drop(permit);
    // A failure has ended the connection; `Wire` keeps it for the reader.
    drop(send(wire, &mut frame));
    (record, frame)
}
