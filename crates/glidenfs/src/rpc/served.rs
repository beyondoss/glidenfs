//! One volume as the event loop sees it: its buffers, the connections it has,
//! and what its requests may hold of the server's threads. The decision is
//! [`glidenfs_kernels::inflight`]; this keeps the counts and who waits.
use super::event::Loop;
use crate::metrics::{Flight, Now};
use crate::{
    buffers::Buffers,
    export::Export,
    sync::{Rank, Ranked, lock},
};
use glidenfs_kernels::inflight::{self, CAPS, Caps, Held};
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Condvar,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) use glidenfs_kernels::inflight::Verdict;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Request,
    Owner,
}

/// A request in flight that is not parked.
#[derive(Clone, Copy)]
struct Since(Instant);

pub(super) struct Gate {
    held: Held,
    /// When each request in flight and not parked started, by ticket.
    running: HashMap<u64, Since>,
    tickets: u64,
    /// Connections keeping a record until a slot returns, oldest first.
    waiting: VecDeque<(Kind, u64)>,
    /// The connections that exist.
    pub(super) connections: HashMap<u64, Arc<super::stream::socket::Socket>>,
    pub(super) closing: bool,
}

pub(super) struct Volume {
    pub(super) export: Arc<Export>,
    pub(super) buffers: Arc<Buffers>,
    pub(super) event_loop: Arc<Loop>,
    gate: Ranked<Gate>,
    /// Signalled when the last connection, or a tick, has ended.
    gone: Condvar,
    /// The gate's `closing`, readable without it.
    closing: AtomicBool,
    pub(super) ticking: AtomicBool,
    caps: Ranked<Caps>,
    #[cfg(test)]
    pub(super) probe: Probe,
}

/// What a test sees of a volume's connections.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Probe {
    /// Runs when a connection's state is back and its socket not yet armed:
    /// the window a test writes into.
    pub(super) before_arm: std::sync::Mutex<Option<Box<dyn FnMut() + Send>>>,
    /// Why each connection that has ended did.
    pub(super) ended: std::sync::Mutex<Vec<Result<(), std::io::ErrorKind>>>,
}

impl Volume {
    pub(super) fn new(
        event_loop: Arc<Loop>,
        export: Arc<Export>,
        fenced: Box<dyn Fn() + Send + Sync>,
    ) -> Arc<Self> {
        let account = Arc::clone(export.volume.account());
        let volume = Arc::new(Self {
            export,
            buffers: Arc::new(Buffers::charged(account)),
            event_loop,
            gate: Ranked::new(
                Rank::Leaf,
                Gate {
                    held: Held::default(),
                    running: HashMap::new(),
                    tickets: 0,
                    waiting: VecDeque::new(),
                    connections: HashMap::new(),
                    closing: false,
                },
            ),
            gone: Condvar::new(),
            closing: AtomicBool::new(false),
            ticking: AtomicBool::new(false),
            caps: Ranked::new(Rank::Leaf, CAPS),
            #[cfg(test)]
            probe: Probe::default(),
        });
        // A request of the volume panicked: its connections close, then the
        // server is told. The other volumes go on.
        let tripped = Arc::downgrade(&volume);
        volume.export.fence.on_trip(move || {
            if let Some(volume) = tripped.upgrade() {
                volume.close();
            }
            fenced();
        });
        volume
    }

    pub(super) fn closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    /// Ask for a slot for one call of connection `token`. A call told to hold
    /// is queued here, under the same lock as the verdict, so that no slot can
    /// return between them unseen.
    pub(super) fn admit(
        self: &Arc<Self>,
        kind: Kind,
        holder: bool,
        token: u64,
    ) -> (Verdict, Option<Ticket>) {
        let caps = lock(&self.caps).map_or(CAPS, |caps| *caps);
        // A poisoned gate is reported by `lock`; its volume takes no call.
        let Ok(mut gate) = lock(&self.gate) else {
            return (Verdict::Delay, None);
        };
        let now = Instant::now();
        let (held, verdict) = match kind {
            Kind::Owner => inflight::owner(gate.held, caps),
            Kind::Request => {
                let unparked = gate.held.requests.saturating_sub(gate.held.parked);
                let stuck = unparked >= inflight::STUCK_LEAST && {
                    let newest = gate.running.values().map(|since| since.0).max();
                    let age = newest.map_or(0, |at| millis(now.saturating_duration_since(at)));
                    inflight::stuck(unparked, age)
                };
                let (short, full) = (self.event_loop.short(), self.event_loop.full());
                inflight::request(gate.held, caps, stuck, short, full, holder)
            }
        };
        gate.held = held;
        match verdict {
            Verdict::Run => {
                gate.tickets = gate.tickets.wrapping_add(1);
                let id = gate.tickets;
                if kind == Kind::Request {
                    gate.running.insert(id, Since(now));
                    self.event_loop.took();
                }
                let ticket = Ticket {
                    volume: Arc::clone(self),
                    kind,
                    id,
                    at: now,
                };
                (verdict, Some(ticket))
            }
            Verdict::Hold => {
                if !gate.waiting.contains(&(kind, token)) {
                    gate.waiting.push_back((kind, token));
                }
                (verdict, None)
            }
            Verdict::Delay => (verdict, None),
        }
    }

    /// Wake the connection that has waited longest for a slot of `kind`.
    fn wake_one(&self, gate: &mut Gate, kind: Kind) {
        if let Some(at) = gate.waiting.iter().position(|(k, _)| *k == kind)
            && let Some((_, token)) = gate.waiting.remove(at)
        {
            self.event_loop.wake(token);
        }
    }

    fn answered(&self, kind: Kind, id: u64) {
        let caps = lock(&self.caps).map_or(CAPS, |caps| *caps);
        let Ok(mut gate) = lock(&self.gate) else {
            return;
        };
        gate.held = match kind {
            Kind::Owner => inflight::owner_answered(gate.held, caps),
            Kind::Request => {
                gate.running.remove(&id);
                self.event_loop.returned();
                inflight::answered(gate.held, caps)
            }
        };
        self.wake_one(&mut gate, kind);
    }

    /// Register a connection; `false` once the volume is closing.
    pub(super) fn join(&self, token: u64, socket: Arc<super::stream::socket::Socket>) -> bool {
        let Ok(mut gate) = lock(&self.gate) else {
            return false;
        };
        if gate.closing {
            return false;
        }
        gate.connections.insert(token, socket);
        true
    }

    /// A connection is gone. Whatever it was woken for goes to the next.
    pub(super) fn left(&self, token: u64) {
        let Ok(mut gate) = lock(&self.gate) else {
            return;
        };
        gate.connections.remove(&token);
        gate.waiting.retain(|(_, waiter)| *waiter != token);
        self.wake_one(&mut gate, Kind::Request);
        self.wake_one(&mut gate, Kind::Owner);
        self.gone.notify_all();
    }

    pub(super) fn ticked(&self) {
        let _gate = lock(&self.gate);
        self.ticking.store(false, Ordering::Release);
        self.gone.notify_all();
    }

    /// For an operator: requests running and parked, and the age of the
    /// oldest running. `false` when the gate is busy, which is not waited for.
    pub(super) fn measure(&self, now: &Now) -> bool {
        let Ok(gate) = self.gate.try_lock() else {
            return false;
        };
        let parked = gate.held.parked;
        let running = gate.held.requests.saturating_sub(parked);
        if let Some(count) = now.in_flight.of(Flight::Running) {
            count.set(running);
        }
        if let Some(count) = now.in_flight.of(Flight::Parked) {
            count.set(parked);
        }
        let oldest = gate.running.values().map(|since| since.0).min();
        now.oldest_request.set(oldest.map(|at| at.elapsed()));
        true
    }

    pub(super) fn connections(&self) -> usize {
        lock(&self.gate).map_or(0, |gate| gate.connections.len())
    }

    /// Requests in flight.
    #[cfg(test)]
    pub(super) fn requests(&self) -> usize {
        lock(&self.gate).map_or(0, |gate| gate.held.requests as usize)
    }

    #[cfg(test)]
    pub(super) fn set_caps(&self, caps: Caps) {
        if let Ok(mut held) = lock(&self.caps) {
            *held = caps;
        }
    }

    /// The closing flag alone, with no socket shut.
    #[cfg(test)]
    pub(super) fn flag(&self) {
        self.closing.store(true, Ordering::Release);
        if let Ok(gate) = lock(&self.gate) {
            for &token in gate.connections.keys() {
                self.event_loop.wake(token);
            }
        }
    }

    pub(super) fn close(&self) {
        let Ok(mut gate) = lock(&self.gate) else {
            return;
        };
        gate.closing = true;
        self.closing.store(true, Ordering::Release);
        for (&token, socket) in &gate.connections {
            socket.stop_reading();
            self.event_loop.wake(token);
        }
    }

    pub(super) fn closed_within(&self, limit: Duration) -> bool {
        let by = Instant::now().checked_add(limit);
        let mut held = lock(&self.gate).ok();
        while let Some(gate) = held.take() {
            if gate.connections.is_empty() && !self.ticking.load(Ordering::Acquire) {
                return true;
            }
            let left = by.map_or(limit, |by| by.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return false;
            }
            held = gate.wait_timeout(&self.gone, left).map(|woken| woken.0);
        }
        // A gate held through a panic: nothing will be signalled, and whoever
        // asks again must not spin.
        std::thread::sleep(by.map_or(limit, |by| by.saturating_duration_since(Instant::now())));
        false
    }
}

fn millis(age: Duration) -> u64 {
    u64::try_from(age.as_millis()).unwrap_or(u64::MAX)
}

/// One call's slot, returned on drop.
pub(super) struct Ticket {
    volume: Arc<Volume>,
    kind: Kind,
    id: u64,
    at: Instant,
}

thread_local! {
    /// The ticket of the request this thread is running.
    static RUNNING: RefCell<Option<(Arc<Volume>, u64)>> = const { RefCell::new(None) };
}

impl Ticket {
    /// When the slot was taken.
    pub(super) fn began(&self) -> Instant {
        self.at
    }

    /// This thread runs the ticket's request until the guard drops.
    pub(super) fn enter(&self) -> Entered {
        let mine = (self.kind == Kind::Request).then(|| (Arc::clone(&self.volume), self.id));
        Entered(RUNNING.with(|running| running.replace(mine)))
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.volume.answered(self.kind, self.id);
    }
}

pub(super) struct Entered(Option<(Arc<Volume>, u64)>);

impl Drop for Entered {
    fn drop(&mut self) {
        let before = self.0.take();
        RUNNING.with(|running| running.replace(before));
    }
}

/// A request that is waiting for a holder, counted until this drops.
pub(crate) struct Parked(Option<(Arc<Volume>, u64)>);

/// Count the request this thread runs as parked, or `None`: its volume has as
/// many parked as it may, and the request is answered DELAY instead. A request
/// that no volume counts may always wait.
pub(crate) fn park() -> Option<Parked> {
    let Some((volume, id)) = RUNNING.with(|running| running.borrow().clone()) else {
        return Some(Parked(None));
    };
    let caps = lock(&volume.caps).map_or(CAPS, |caps| *caps);
    {
        let mut gate = lock(&volume.gate).ok()?;
        let (held, parked) = inflight::park(gate.held, caps);
        if !parked {
            return None;
        }
        gate.held = held;
        gate.running.remove(&id);
    }
    Some(Parked(Some((volume, id))))
}

impl Drop for Parked {
    fn drop(&mut self) {
        let Some((volume, id)) = self.0.take() else {
            return;
        };
        let caps = lock(&volume.caps).map_or(CAPS, |caps| *caps);
        if let Ok(mut gate) = lock(&volume.gate) {
            gate.held = inflight::unpark(gate.held, caps);
            gate.running.insert(id, Since(Instant::now()));
        }
    }
}
