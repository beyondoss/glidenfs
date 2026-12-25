//! Calls that wait hold no reader, no slot and no worker: they are parked in
//! the transport, and this takes them up again, when an event of the server
//! says so or after a pause.
use super::rule::LetGo;
use crate::{fuse, log, sync::lock};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    io,
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// Threads that make the calls taken up again. A call here never waits for
/// another of them.
const WORKERS: usize = 4;

/// The way to have a parked call made again.
#[derive(Clone)]
pub(super) struct Later(Sender<(Instant, fuse::Waiting)>);

impl Later {
    /// Start the threads; `run` gets each call whose time has come.
    pub(super) fn start(run: impl Fn(fuse::Waiting) + Send + Sync + 'static) -> io::Result<Self> {
        let (parked, due) = mpsc::channel::<(Instant, fuse::Waiting)>();
        let (ready, taken) = mpsc::channel::<fuse::Waiting>();
        let taken = Arc::new(Mutex::new(taken));
        let run = Arc::new(run);
        for _ in 0..WORKERS {
            let (taken, run) = (Arc::clone(&taken), Arc::clone(&run));
            thread::Builder::new().spawn(move || {
                loop {
                    let next = lock(&taken).recv();
                    let Ok(waiting) = next else { break };
                    run(waiting);
                }
            })?;
        }
        thread::Builder::new().spawn(move || {
            let mut order = BinaryHeap::new();
            let mut held = BTreeMap::new();
            let mut seen = 0u64;
            loop {
                let pause = order.peek().map_or(
                    Duration::from_secs(3600),
                    |Reverse((at, _)): &Reverse<(Instant, u64)>| {
                        at.saturating_duration_since(Instant::now())
                    },
                );
                match due.recv_timeout(pause) {
                    Ok((at, waiting)) => {
                        seen += 1;
                        order.push(Reverse((at, seen)));
                        held.insert(seen, waiting);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                while let Some(Reverse((at, number))) = order.peek().copied()
                    && at <= Instant::now()
                {
                    order.pop();
                    if let Some(waiting) = held.remove(&number)
                        && ready.send(waiting).is_err()
                    {
                        log(format_args!("no worker takes up parked calls"));
                    }
                }
            }
        })?;
        Ok(Self(parked))
    }

    /// Make `waiting` again now: what it waited for has come.
    pub(super) fn wake(&self, waiting: fuse::Waiting) {
        self.send(Duration::ZERO, waiting);
    }

    /// Make `waiting`, put off by the server, again after `pause`.
    pub(super) fn after(&self, pause: Duration, waiting: fuse::Waiting, _: LetGo) {
        self.send(pause, waiting);
    }

    fn send(&self, pause: Duration, waiting: fuse::Waiting) {
        // A dropped `Waiting` answers its program EIO.
        if self.0.send((Instant::now() + pause, waiting)).is_err() {
            log(format_args!("a parked call could not be kept"));
        }
    }
}
