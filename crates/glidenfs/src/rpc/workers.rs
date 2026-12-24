//! One export's worker threads: started when a request needs one, at most a
//! fixed number, and gone after a quiet period, so an idle export holds none.
//! There is no queue. A request is taken only by a thread that is free for it,
//! or by a new one below the limit, so none ever waits for a thread; refused,
//! its reader runs it.
//!
//! The thread that became free last takes the next request: a lightly loaded
//! server keeps using the same few threads, whose stacks and CPUs are warm.
use crate::{
    limits::{EXPORT_WORKERS, PROCESS_WORKERS, WORKER_QUIET},
    report::report,
    sync::lock_io,
};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
};

/// What a worker thread is called.
pub(crate) const WORKER_NAME: &str = "nfs-worker";

/// The most worker threads each export has when the process serves `exports`
/// of them.
pub(crate) fn per_export(exports: usize) -> usize {
    (PROCESS_WORKERS / exports.max(1)).clamp(1, EXPORT_WORKERS)
}

/// How to hand a free thread its next job. The job takes it along, so a
/// thread that is not free cannot be handed one.
struct Free<J> {
    thread: usize,
    jobs: SyncSender<(J, Free<J>)>,
}

/// Raises the stop flag if its thread unwinds.
pub(crate) struct StopOnPanic<'a>(pub(crate) &'a AtomicBool);
impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::Release);
        }
    }
}

struct State<J> {
    /// The free threads, the one free last on top.
    free: Vec<Free<J>>,
    /// Threads that exist, free or not.
    live: usize,
    /// Threads ever started: the next one's number.
    started: usize,
    closed: bool,
}

pub(crate) struct Workers<J> {
    state: Mutex<State<J>>,
    limit: usize,
}

impl<J: Send> Workers<J> {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(State {
                free: Vec::new(),
                live: 0,
                started: 0,
                closed: false,
            }),
            limit,
        }
    }

    /// Hand `job` to a free thread, or to a new one below the limit, started
    /// in `scope`; otherwise give it back.
    pub(crate) fn offer<'scope, 'env>(
        &'env self,
        scope: &'scope thread::Scope<'scope, 'env>,
        stop: &'env AtomicBool,
        run: impl Fn(J) + Send + 'scope,
        job: J,
    ) -> Result<(), J>
    where
        J: 'env,
    {
        let number = {
            let Ok(mut state) = lock_io(&self.state) else {
                return Err(job);
            };
            if let Some(free) = state.free.pop() {
                drop(state);
                return Self::hand(free, job);
            }
            if state.closed || state.live >= self.limit {
                return Err(job);
            }
            state.live += 1;
            state.started += 1;
            state.started
        };
        let (sender, jobs) = sync_channel(1);
        let spawned = thread::Builder::new()
            .name(WORKER_NAME.into())
            .spawn_scoped(scope, move || {
                let _panic = StopOnPanic(stop);
                self.serve(number, &jobs, run);
            });
        match spawned {
            Ok(_) => Self::hand(
                Free {
                    thread: number,
                    jobs: sender,
                },
                job,
            ),
            Err(e) => {
                report(format_args!("worker thread: {e}"));
                self.left();
                Err(job)
            }
        }
    }

    /// Fails only if the thread has died, and then the job comes back.
    fn hand(free: Free<J>, job: J) -> Result<(), J> {
        let jobs = free.jobs.clone();
        jobs.send((job, free)).map_err(|refused| refused.0.0)
    }

    fn serve(&self, number: usize, jobs: &Receiver<(J, Free<J>)>, run: impl Fn(J)) {
        let mut next = jobs.recv().map_err(RecvTimeoutError::from);
        loop {
            next = match next {
                Ok((job, free)) => {
                    run(job);
                    self.release(free);
                    jobs.recv_timeout(WORKER_QUIET)
                }
                Err(RecvTimeoutError::Timeout) if !self.retire(number) => {
                    // A reader has just taken this thread: its job is coming.
                    jobs.recv().map_err(RecvTimeoutError::from)
                }
                Err(_) => break,
            };
        }
        self.left();
    }

    /// The thread behind `free` is free again, unless the threads are ending.
    fn release(&self, free: Free<J>) {
        // A poisoned state is reported by `lock_io`; dropping `free` then ends
        // the thread.
        if let Ok(mut state) = lock_io(&self.state)
            && !state.closed
        {
            state.free.push(free);
        }
    }

    /// Take a quiet thread off the free list, so no job can be handed to it.
    fn retire(&self, number: usize) -> bool {
        let Ok(mut state) = lock_io(&self.state) else {
            return true;
        };
        let Some(at) = state.free.iter().position(|free| free.thread == number) else {
            return false;
        };
        state.free.remove(at);
        true
    }

    fn left(&self) {
        if let Ok(mut state) = lock_io(&self.state) {
            state.live -= 1;
        }
    }

    /// Take no more jobs and end the threads once they have run what they
    /// took.
    pub(crate) fn close(&self) {
        if let Ok(mut state) = lock_io(&self.state) {
            state.closed = true;
            // A thread whose way in is gone leaves.
            state.free.clear();
        }
    }

    /// Threads that exist now.
    #[cfg(test)]
    pub(crate) fn live(&self) -> usize {
        lock_io(&self.state).map_or(0, |state| state.live)
    }

    /// Threads with a job now.
    #[cfg(test)]
    pub(crate) fn busy(&self) -> usize {
        lock_io(&self.state).map_or(0, |state| state.live - state.free.len())
    }
}
