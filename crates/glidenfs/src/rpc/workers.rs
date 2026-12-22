//! One export's worker threads: a fixed number, spawned when the listener
//! starts, and no queue. A request is taken only by a thread that is free for
//! it, so none ever waits for a thread; refused, its reader runs it.
//!
//! The thread that became free last takes the next request: a lightly loaded
//! server keeps using the same few threads, whose stacks and CPUs are warm.
use crate::{
    limits::{EXPORT_WORKERS, PROCESS_WORKERS},
    server::StopOnPanic,
    sync::lock_io,
};
use std::{
    io,
    sync::{
        Mutex,
        atomic::AtomicBool,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

/// What a worker thread is called.
pub(crate) const WORKER_NAME: &str = "nfs-worker";

/// Each export's worker threads when the process serves `exports` of them.
pub(crate) fn per_export(exports: usize) -> usize {
    (PROCESS_WORKERS / exports.max(1)).clamp(1, EXPORT_WORKERS)
}

/// How to hand a free thread its next job. The job takes the way back with
/// it, so a thread that is not free cannot be handed one.
struct Free<J>(SyncSender<(J, Free<J>)>);

impl<J> Clone for Free<J> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

struct State<J> {
    /// The free threads, the one free last on top.
    free: Vec<Free<J>>,
    closed: bool,
}

pub(crate) struct Workers<J> {
    state: Mutex<State<J>>,
    size: usize,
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
            // A thread whose way in is gone leaves.
            state.free.clear();
        }
    }
}

impl<J: Send> Workers<J> {
    pub(crate) fn new(size: usize) -> Self {
        Self {
            state: Mutex::new(State {
                free: Vec::with_capacity(size),
                closed: false,
            }),
            size,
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
    ) -> io::Result<Closing<'env, J>>
    where
        J: 'env,
    {
        let closing = Closing(self);
        for _ in 0..self.size {
            let (sender, jobs) = sync_channel(1);
            // Free from the start: a job sent early waits in the channel.
            self.release(Free(sender));
            thread::Builder::new()
                .name(WORKER_NAME.into())
                .spawn_scoped(scope, move || {
                    let _panic = StopOnPanic(stop);
                    self.serve(&jobs, run);
                })?;
        }
        Ok(closing)
    }

    fn serve(&self, jobs: &Receiver<(J, Free<J>)>, run: impl Fn(J)) {
        while let Ok((job, free)) = jobs.recv() {
            run(job);
            self.release(free);
        }
    }

    /// The thread behind `free` is free again, unless the threads are ending.
    fn release(&self, free: Free<J>) {
        if let Ok(mut state) = lock_io(&self.state)
            && !state.closed
        {
            state.free.push(free);
        }
    }

    /// Hand `job` to a free thread, or give it back.
    pub(crate) fn offer(&self, job: J) -> Result<(), J> {
        #[cfg(all(test, feature = "krb5i"))]
        self.offered
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(free) = lock_io(&self.state)
            .ok()
            .and_then(|mut state| state.free.pop())
        else {
            return Err(job);
        };
        let thread = free.clone();
        // Fails only if the thread has died, and then the job comes back.
        thread.0.send((job, free)).map_err(|refused| refused.0.0)
    }

    /// How many requests readers offered for execution elsewhere.
    #[cfg(all(test, feature = "krb5i"))]
    pub(crate) fn offered(&self) -> usize {
        self.offered.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Threads with a job now.
    #[cfg(test)]
    pub(crate) fn busy(&self) -> usize {
        lock_io(&self.state).map_or(0, |state| self.size - state.free.len())
    }
}
