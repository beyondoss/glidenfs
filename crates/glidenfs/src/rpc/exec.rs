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
use super::Wire;
use crate::{
    nfs::Parked,
    pool::{Permit, Share},
    server::Export,
    session::lock_io,
    xdr::Output,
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

/// A worker with no job leaves after this long. The next request spawns one.
const PARK: Duration = Duration::from_secs(1);

/// RPC accept_stat GARBAGE_ARGS (RFC 5531 §9).
const GARBAGE_ARGS: u32 = 4;

/// A request the reader has admitted: what is left to execute, its reply so
/// far, and the executor permit it holds while it runs.
pub(super) struct Job {
    pub(super) parked: Box<Parked>,
    pub(super) out: Output,
    permit: Option<Permit>,
}

impl Job {
    pub(super) fn new(parked: Box<Parked>, out: Output) -> Self {
        Self {
            parked,
            out,
            permit: None,
        }
    }
}

/// The buffers one request used, ready for the next.
pub(super) type Buffers = (Vec<u8>, Output);

#[derive(Default)]
struct State {
    /// Jobs handed to a worker that is parked and has not woken yet. Never
    /// longer than `parked`, except for the one job a spawn is about to take.
    queue: VecDeque<Job>,
    parked: usize,
    workers: usize,
    closed: bool,
    spare: Vec<Buffers>,
}

#[derive(Default)]
struct Lane {
    state: Mutex<State>,
    wake: Condvar,
    /// The first write failure, so the reader ends the connection.
    failed: Mutex<Option<io::ErrorKind>>,
    /// Requests offered to [`Exec::submit`], for tests.
    #[cfg(test)]
    submitted: std::sync::atomic::AtomicUsize,
}

pub(super) struct Exec<'scope, 'env, W> {
    scope: &'scope thread::Scope<'scope, 'env>,
    export: &'env Export,
    wire: &'env Wire<W>,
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
        wire: &'env Wire<W>,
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
    pub(super) fn wire(&self) -> &'env Wire<W> {
        self.wire
    }

    /// Whether requests may leave the reader at all.
    pub(super) fn enabled(&self) -> bool {
        self.share.is_some()
    }

    /// The error that ended this connection's writes, if any.
    pub(super) fn failure(&self) -> io::Result<()> {
        match lock_io(&self.lane.failed)?.take() {
            Some(kind) => Err(kind.into()),
            None => Ok(()),
        }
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
    pub(super) fn submit(&self, mut job: Job) -> Result<(), Job> {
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
        let spawned =
            thread::Builder::new().spawn_scoped(self.scope, move || work(export, wire, stop, lane));
        if let Err(e) = spawned {
            crate::server::report(format_args!("connection worker: {e}"));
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
        serve(job, self.export, self.wire, self.lane)
    }
}

/// One worker thread: serve jobs until none comes for [`PARK`] or the
/// connection closes.
fn work<W: Write>(export: &Export, wire: &Wire<W>, stop: &AtomicBool, lane: &Lane) {
    let _panic = crate::server::StopOnPanic(stop);
    while let Some(job) = next(lane) {
        let buffers = serve(job, export, wire, lane);
        if let Ok(mut state) = lock_io(&lane.state)
            && state.spare.len() < PER_CONNECTION
        {
            state.spare.push(buffers);
        }
    }
}

/// The next job, waiting up to [`PARK`]; `None` when the worker should go.
fn next(lane: &Lane) -> Option<Job> {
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

/// Execute the rest of an admitted COMPOUND, give its permit back, send the
/// reply. The lease pin and the session reference drop after the reply is
/// written (RFC 8881 §8.3: renewal is by completed requests).
fn serve<W: Write>(mut job: Job, export: &Export, wire: &Wire<W>, lane: &Lane) -> Buffers {
    if job.parked.run(&mut job.out, export).is_err() {
        job.out.0.truncate(12);
        job.out.words(&[0, 0, 0, GARBAGE_ARGS]);
    }
    job.permit = None;
    if let Err(e) = wire.send(&mut job.out)
        && let Ok(mut failed) = lock_io(&lane.failed)
    {
        failed.get_or_insert(e.kind());
    }
    let record = job.parked.take_record();
    (record, job.out)
}
