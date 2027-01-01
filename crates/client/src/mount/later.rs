//! Calls that wait hold no thread and no slot: they are parked in the
//! transport, and this takes them up again, when an event of the server says so
//! or after a pause.
use super::rule::LetGo;
use crate::{
    fuse,
    pool::{self, End, Lane, Pool},
    sync::lock,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Calls of one mount taken up again that are made at once. A call here never
/// waits for another of them; one that waits long for the server leaves its
/// place ([`pool::waits_in_place`]).
const AT_ONCE: usize = 4;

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

/// The way to have a parked call made again.
#[derive(Clone)]
pub(super) struct Later(Arc<Parked>);

struct Parked {
    queue: Mutex<Queue<fuse::Waiting>>,
    proceeds: AtomicU64,
    lane: Arc<Lane>,
    run: Box<dyn Fn(fuse::Waiting) + Send + Sync>,
    pool: &'static Pool,
}

impl Parked {
    fn take_up(self: &Arc<Self>, waiting: fuse::Waiting) {
        let parked = Arc::clone(self);
        self.lane.run(move || (parked.run)(waiting));
    }

    fn due(self: &Arc<Self>) {
        loop {
            let due = lock(&self.queue).due(Instant::now());
            let Some(waiting) = due else { return };
            self.take_up(waiting);
        }
    }
}

impl Later {
    /// `run` gets each call whose time has come.
    pub(super) fn start(
        end: &Arc<End>,
        run: impl Fn(fuse::Waiting) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Ok(Self(Arc::new(Parked {
            queue: Mutex::new(Queue::new()),
            proceeds: AtomicU64::new(0),
            lane: Lane::of_waits(AT_ONCE, end)?,
            run: Box::new(run),
            pool: pool::pool()?,
        })))
    }

    /// The PROCEEDs heard so far, to be said to [`Later::after`].
    pub(super) fn told(&self) -> u64 {
        self.0.proceeds.load(Ordering::Acquire)
    }

    /// The server says to ask again what it told to wait.
    pub(super) fn proceed(&self) {
        let all: Vec<_> = {
            let mut queue = lock(&self.0.queue);
            self.0.proceeds.fetch_add(1, Ordering::Release);
            queue.all().collect()
        };
        all.into_iter().for_each(|waiting| self.0.take_up(waiting));
    }

    /// Make `waiting` again now: what it waited for has come.
    pub(super) fn wake(&self, waiting: fuse::Waiting) {
        self.0.take_up(waiting);
    }

    /// Make `waiting`, put off by the server, again after `pause`, or when the
    /// server says to. `told` is what [`Later::told`] said before the call
    /// was made.
    pub(super) fn after(&self, pause: Duration, told: u64, waiting: fuse::Waiting, _: LetGo) {
        {
            // Under the queue's lock, so that a PROCEED is either counted
            // here or finds the call queued.
            let mut queue = lock(&self.0.queue);
            if told == self.told() {
                queue.push(Instant::now() + pause, waiting);
                let parked: Weak<Parked> = Arc::downgrade(&self.0);
                self.0.pool.after(pause, move || {
                    if let Some(parked) = parked.upgrade() {
                        parked.due();
                    }
                });
                return;
            }
        }
        self.0.take_up(waiting);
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
        assert_eq!(queue.due(now + Duration::from_secs(3)), None);
    }
}
