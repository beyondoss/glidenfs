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
        atomic::{AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// Threads that make the calls taken up again. A call here never waits for
/// another of them.
const WORKERS: usize = 4;

/// The calls whose time has not come. PROCEED brings every one of them to now,
/// and one put off by an answer that a PROCEED overtook as well.
struct Queue<T> {
    order: BinaryHeap<Reverse<(Instant, u64)>>,
    held: BTreeMap<u64, T>,
    seen: u64,
}

impl<T> Queue<T> {
    fn new() -> Self {
        Self {
            order: BinaryHeap::new(),
            held: BTreeMap::new(),
            seen: 0,
        }
    }

    fn push(&mut self, at: Instant, item: T) {
        self.seen += 1;
        self.order.push(Reverse((at, self.seen)));
        self.held.insert(self.seen, item);
    }

    /// How long until the next one is due.
    fn pause(&self, now: Instant) -> Duration {
        self.order
            .peek()
            .map_or(Duration::from_secs(3600), |Reverse((at, _))| {
                at.saturating_duration_since(now)
            })
    }

    fn due(&mut self, now: Instant) -> Option<T> {
        let Reverse((at, number)) = self.order.peek().copied()?;
        if at > now {
            return None;
        }
        self.order.pop();
        self.held.remove(&number)
    }

    fn all(&mut self) -> impl Iterator<Item = T> + use<T> {
        self.order.clear();
        std::mem::take(&mut self.held).into_values()
    }
}

enum Message {
    At {
        at: Instant,
        /// The PROCEEDs heard before the answer that put it off.
        told: Option<u64>,
        waiting: fuse::Waiting,
    },
    Proceed,
}

/// The way to have a parked call made again.
#[derive(Clone)]
pub(super) struct Later {
    parked: Sender<Message>,
    proceeds: Arc<AtomicU64>,
}

impl Later {
    /// Start the threads; `run` gets each call whose time has come.
    pub(super) fn start(run: impl Fn(fuse::Waiting) + Send + Sync + 'static) -> io::Result<Self> {
        let (parked, due) = mpsc::channel::<Message>();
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
        let proceeds = Arc::new(AtomicU64::new(0));
        let heard = Arc::clone(&proceeds);
        thread::Builder::new().spawn(move || {
            let mut queue = Queue::new();
            let take_up = |waiting| {
                if ready.send(waiting).is_err() {
                    log(format_args!("no worker takes up parked calls"));
                }
            };
            loop {
                match due.recv_timeout(queue.pause(Instant::now())) {
                    Ok(Message::At { at, told, waiting }) => {
                        // Counted before it is said: one not seen here is
                        // still to come down the channel, behind this.
                        if told.is_some_and(|told| told != heard.load(Ordering::Acquire)) {
                            take_up(waiting);
                        } else {
                            queue.push(at, waiting);
                        }
                    }
                    Ok(Message::Proceed) => queue.all().for_each(take_up),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                while let Some(waiting) = queue.due(Instant::now()) {
                    take_up(waiting);
                }
            }
        })?;
        Ok(Self { parked, proceeds })
    }

    /// The PROCEEDs heard so far, to be said to [`Later::after`].
    pub(super) fn told(&self) -> u64 {
        self.proceeds.load(Ordering::Acquire)
    }

    /// The server says to ask again what it told to wait.
    pub(super) fn proceed(&self) {
        self.proceeds.fetch_add(1, Ordering::Release);
        self.send(Message::Proceed);
    }

    /// Make `waiting` again now: what it waited for has come.
    pub(super) fn wake(&self, waiting: fuse::Waiting) {
        self.send(Message::At {
            at: Instant::now(),
            told: None,
            waiting,
        });
    }

    /// Make `waiting`, put off by the server, again after `pause`, or when the
    /// server says to. `told` is what [`Later::told`] said before the call
    /// was made.
    pub(super) fn after(&self, pause: Duration, told: u64, waiting: fuse::Waiting, _: LetGo) {
        self.send(Message::At {
            at: Instant::now() + pause,
            told: Some(told),
            waiting,
        });
    }

    fn send(&self, message: Message) {
        // A dropped `Waiting` answers its program EIO.
        if self.parked.send(message).is_err() {
            log(format_args!("a parked call could not be kept"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proceed_brings_every_put_off_call_to_now() {
        let now = Instant::now();
        let mut queue = Queue::new();
        queue.push(now + Duration::from_secs(1), 1);
        queue.push(now + Duration::from_secs(2), 2);
        assert_eq!(queue.due(now), None);
        assert_eq!(queue.all().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(queue.pause(now), Duration::from_secs(3600));
    }
}
