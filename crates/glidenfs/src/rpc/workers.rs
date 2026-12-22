//! One export's worker threads: a fixed number, spawned when the listener
//! starts, and no queue. A request is taken only if a thread is free for it,
//! so none ever waits for a thread; refused, its reader runs it.
use crate::{
    limits::{EXPORT_WORKERS, PROCESS_WORKERS},
    server::StopOnPanic,
    sync::lock_io,
};
use std::{
    collections::VecDeque,
    io,
    sync::{Condvar, Mutex, atomic::AtomicBool},
    thread,
};

/// What a worker thread is called.
pub(crate) const WORKER_NAME: &str = "nfs-worker";

/// Each export's worker threads when the process serves `exports` of them.
pub(crate) fn per_export(exports: usize) -> usize {
    (PROCESS_WORKERS / exports.max(1)).clamp(1, EXPORT_WORKERS)
}

struct State<J> {
    /// Taken and not yet picked up by a thread.
    jobs: VecDeque<J>,
    /// Jobs picked up and not finished.
    busy: usize,
    closed: bool,
}

pub(crate) struct Workers<J> {
    size: usize,
    state: Mutex<State<J>>,
    work: Condvar,
    /// Jobs offered, for tests.
    #[cfg(all(test, feature = "krb5i"))]
    offered: std::sync::atomic::AtomicUsize,
}

/// Ends the threads when dropped, once they have run what they took.
pub(crate) struct Closing<'a, J>(&'a Workers<J>);

impl<J> Drop for Closing<'_, J> {
    fn drop(&mut self) {
        // A poisoned state is reported by `lock_io`; its threads have left.
        if let Ok(mut state) = lock_io(&self.0.state) {
            state.closed = true;
        }
        self.0.work.notify_all();
    }
}

impl<J: Send> Workers<J> {
    pub(crate) fn new(size: usize) -> Self {
        Self {
            size,
            state: Mutex::new(State {
                jobs: VecDeque::new(),
                busy: 0,
                closed: false,
            }),
            work: Condvar::new(),
            #[cfg(all(test, feature = "krb5i"))]
            offered: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Spawn the threads in `scope`. They leave when the guard drops.
    pub(crate) fn start<'scope, 'env>(
        &'env self,
        scope: &'scope thread::Scope<'scope, 'env>,
        stop: &'env AtomicBool,
        run: impl Fn(J) + Send + Copy + 'env,
    ) -> io::Result<Closing<'env, J>> {
        let closing = Closing(self);
        for _ in 0..self.size {
            thread::Builder::new()
                .name(WORKER_NAME.into())
                .spawn_scoped(scope, move || {
                    let _panic = StopOnPanic(stop);
                    while let Some(job) = self.next() {
                        run(job);
                        self.finished();
                    }
                })?;
        }
        Ok(closing)
    }

    /// Hand `job` to a free thread, or give it back.
    pub(crate) fn offer(&self, job: J) -> Result<(), J> {
        #[cfg(all(test, feature = "krb5i"))]
        self.offered
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Ok(mut state) = lock_io(&self.state) else {
            return Err(job);
        };
        if state.closed || state.jobs.len() + state.busy >= self.size {
            return Err(job);
        }
        state.jobs.push_back(job);
        drop(state);
        self.work.notify_one();
        Ok(())
    }

    fn next(&self) -> Option<J> {
        let mut state = lock_io(&self.state).ok()?;
        loop {
            if let Some(job) = state.jobs.pop_front() {
                state.busy += 1;
                return Some(job);
            }
            if state.closed {
                return None;
            }
            state = self.work.wait(state).ok()?;
        }
    }

    fn finished(&self) {
        if let Ok(mut state) = lock_io(&self.state) {
            state.busy -= 1;
        }
    }

    /// How many requests readers offered for execution elsewhere.
    #[cfg(all(test, feature = "krb5i"))]
    pub(crate) fn offered(&self) -> usize {
        self.offered.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Threads with a job now.
    #[cfg(test)]
    pub(crate) fn busy(&self) -> usize {
        lock_io(&self.state).map_or(0, |s| s.busy + s.jobs.len())
    }
}
