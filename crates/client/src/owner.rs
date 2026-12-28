//! What a worker holds of the folders it owns, behind one lock: the holder
//! ([`Owned`]), the nodes ([`Tree`]) and the calls that wait. Nothing under the
//! lock touches the network, so whoever talks to the server takes what is due,
//! lets go, sends, and hands the answer back.
//!
//! Every answer of the server comes in through [`Owner::event`] or
//! [`Owner::handles`]; both let go of what the ring no longer needs and wake
//! the calls that may now be answered.
use crate::{
    holder::{Draft, Owned},
    link::named_ids,
    nfs::{Client, Of},
    notices::Notices,
    platform::Counter,
    probe::{self, Point},
    ring::{Entry, Leaving, Mount, Stamp},
    sync::lock,
    tree::{Handle, Tree},
};
use glidenfs_kernels::ownership::{
    Boot, CrossId, GrantId, Millis, Node, NodeId, OwnerId, Position,
    holder::{Answer, Call, Clock, Due, Event, Holder, Saved, Tell, gone, heard, log_end, waits},
    window::{Naming, forgets_handle, naming},
};
use glidenfs_wire::{
    attr::Time,
    owner::{Change, Made},
};
use rustix::time::{ClockId, clock_gettime};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

/// What makes a call that waits be looked at again. Run outside the lock; it
/// must not block, so it hands the call to whoever serves it.
pub type Wake = Box<dyn FnOnce() + Send>;

/// How far the log is, at the holder and at the server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    /// Durable at the server.
    pub base: Position,
    /// Applied by the server, as far as it has said.
    pub applied: Position,
    /// In the ring: these may be sent.
    pub written: Position,
}

/// The state of one worker's owner.
pub struct Owner {
    state: Mutex<State>,
    /// Signalled when something may have become due.
    changed: Condvar,
    /// The platform's generation of this guest.
    counter: Counter,
    /// The generation the holder was last told of, read without the state.
    told: AtomicU64,
    /// What the guest kernel is to forget.
    notices: Arc<Notices>,
}

pub(crate) struct State {
    pub(crate) owned: Owned,
    pub(crate) tree: Tree,
    parked: Vec<Wake>,
    /// The creates still in the ring whose object's handle has not been read
    /// from the server instance that answers: the ring is not let go past the
    /// first, and none is taken as applied or durable past it.
    unhandled: BTreeMap<Position, NodeId>,
    /// The creates of the ring this worker's tree has no node of (a new boot
    /// has a new memory), with the handle once said: later entries still name
    /// them by id.
    orphans: HashMap<NodeId, Option<Handle>>,
    /// The server's instance, as the latest HELLO said.
    instance: Option<u64>,
    /// How far the server last said it has applied, which the holder takes
    /// only as far as [`heard`] lets it.
    said: Position,
    /// Objects the log made, by the entry that did, until that is durable.
    unsynced: BTreeMap<NodeId, Position>,
    /// The creates that an entry still to be sent names by id, by where they
    /// are, each with the last entry that does. Such a create stays in the
    /// ring: it is all a successor, or a new boot, has to find the object by.
    by_id: BTreeMap<Position, (NodeId, Position)>,
    /// The durable position `unsynced` was last swept to.
    swept: Position,
    /// Counts what may have changed what is due.
    changes: u64,
    /// How many are in [`Owner::wait`]: nobody is signalled when none is.
    waiting: usize,
    /// Counts the events that may end a wait.
    ends: u64,
    serving: Serving,
    /// What the holder says it has lost, for those outside the lock.
    losses: Arc<AtomicU64>,
    /// What the latest loss took.
    taken: Taken,
    /// The mount's opens, once it has them.
    client: Option<Arc<Client>>,
}

/// What a loss took: what had a change the server does not hold, or everything
/// where that cannot be known.
#[derive(Default)]
struct Taken {
    all: bool,
    nodes: HashSet<NodeId>,
}

impl Taken {
    fn has(&self, node: NodeId) -> bool {
        self.all || self.nodes.contains(&node)
    }
}

/// What ending a request found.
pub struct Answered {
    /// The log is lost, and may be begun again once no file it took is open.
    pub lost: bool,
    /// Whether what the server holds could be let go.
    pub released: io::Result<()>,
}

/// The requests not yet answered that have logged, and those an earlier worker
/// left unanswered. The ring keeps the entry one of them wrote, so that a
/// successor finds it.
#[derive(Default)]
struct Serving {
    mount: Mount,
    requests: HashSet<u64>,
}

impl Serving {
    /// Whether the request that wrote `stamp` in boot `boot` is one of these.
    fn awaits(&self, boot: Boot, stamp: &Stamp) -> bool {
        stamp.boot == boot && stamp.mount == self.mount && self.requests.contains(&stamp.unique)
    }
}

impl Owner {
    /// Take up `owned` and `tree`, laying what the ring holds over the records.
    pub fn new(owned: Owned, tree: Tree) -> io::Result<Self> {
        let state_losses = owned.holder().losses;
        let mut state = State {
            owned,
            tree,
            parked: Vec::new(),
            unhandled: BTreeMap::new(),
            orphans: HashMap::new(),
            instance: None,
            said: Position(0),
            unsynced: BTreeMap::new(),
            by_id: BTreeMap::new(),
            swept: Position(0),
            waiting: 0,
            changes: 0,
            ends: 0,
            serving: Serving::default(),
            losses: Arc::new(AtomicU64::new(state_losses)),
            taken: Taken::default(),
            client: None,
        };
        // A new memory file names no node, and lost changes are not so. Nor is
        // what an earlier boot logged: its programs and nodes went with it,
        // and this boot's tree need not know the folders it names. Of those,
        // only the handles the ring's creates wait for are kept up with.
        let shown = !state.tree.is_empty() && !state.owned.holder().lost;
        let boot = state.owned.holder().boot;
        let held: Vec<(Position, Boot)> = state
            .owned
            .ring()
            .stamps()
            .map(|s| (s.position, s.boot))
            .collect();
        for (position, logged) in held {
            if let Some(entry) = state.owned.entry(position)? {
                let (time, change) = entry.change()?;
                let node = entry.stamp.node;
                if shown && logged == boot {
                    state.show(position, node, time, &change)?;
                    continue;
                }
                state.names_by_id(position, &change);
                if matches!(change, Change::Create { .. }) {
                    state.unhandled.insert(position, node);
                    state.unsynced.insert(node, position);
                    state.orphans.insert(node, None);
                }
            }
        }
        // An earlier worker may have died between a loss and saying so here.
        if state.owned.holder().lost {
            state.lose_unsent()?;
        }
        Ok(Self {
            state: Mutex::new(state),
            changed: Condvar::new(),
            counter: Counter::Still,
            told: AtomicU64::new(0),
            notices: Arc::default(),
        })
    }

    /// Read the generation from `counter` from here on.
    pub(crate) fn counting(mut self, counter: Counter) -> Self {
        self.counter = counter;
        let generation = self.holder(|h| h.generation);
        *self.told.get_mut() = generation;
        self
    }

    /// The machine was stopped: what the guest kernel kept from before goes.
    pub(crate) fn stopped(&self) {
        self.forget_kept(&self.state());
    }

    fn forget_kept(&self, state: &State) {
        self.notices.forget(state.tree.every());
    }

    /// What the guest kernel is to forget, for the thread that tells it.
    pub fn notices(&self) -> Arc<Notices> {
        Arc::clone(&self.notices)
    }

    /// Whether a folder lent now could be worked in alone: the log has room.
    pub fn room(&self) -> bool {
        let room = self.state().owned.room();
        room.unwrap_or_else(|e| {
            crate::log(format_args!("the log's disk: {e}"));
            false
        })
    }

    /// Whether HELLO may be said: the number it says is on disk.
    pub fn named(&self) -> bool {
        self.state().owned.named()
    }

    /// The count of losses, kept up with the holder's.
    pub fn losses(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.state().losses)
    }

    /// Say which opens are `client`'s: a loss takes only some of them.
    pub(crate) fn follow(&self, client: Arc<Client>) {
        self.state().client = Some(client);
    }

    /// The server is short of what it had made durable: which files went with
    /// that cannot be known, so every open is taken.
    pub(crate) fn rolled_back(&self) {
        let mut state = self.state();
        state.taken.all = true;
        if let Some(client) = &state.client {
            client.lose_all();
        }
    }

    /// The requests of `mount` an earlier worker did not answer, before any
    /// message of the server is taken.
    pub fn resume(&self, mount: Mount, unanswered: impl IntoIterator<Item = u64>) {
        let mut state = self.state();
        state.serving.mount = mount;
        state.serving.requests.extend(unanswered);
    }

    /// The request `unique` has been answered: its entry may go.
    pub fn answered(&self, unique: u64) -> Answered {
        self.state().answered(unique)
    }

    /// [`Owner::answered`] of a request with no crossing left; `None`, and
    /// nothing done, for one whose crossing is to be ended first.
    pub(crate) fn answered_uncrossed(&self, unique: u64) -> Option<Answered> {
        let mut state = self.state();
        let id = CrossId(unique);
        if state.owned.holder().crossings.iter().any(|c| c.id == id) {
            return None;
        }
        Some(state.answered(unique))
    }

    /// The owner id the log is under: another after a loss or a renewal.
    pub fn id(&self) -> OwnerId {
        self.state().owned.ring().owner()
    }

    /// The owner id a loss set aside, by this worker or an earlier one, whose
    /// grants the server has not all got back.
    pub fn spent(&self) -> io::Result<Option<OwnerId>> {
        self.state().owned.ring().spent()
    }

    /// The server has back every grant it gave `owner`.
    pub fn returned(&self, owner: OwnerId) -> io::Result<()> {
        self.state().owned.ring().returned(owner)
    }

    /// No file a loss took is open: set the lost log aside and begin again
    /// under a new owner id. False: nothing was lost, or a request is still to
    /// be answered from the log.
    pub fn clear(&self) -> io::Result<bool> {
        let clock = self.clock();
        let (cleared, woken) = {
            let mut state = self.state();
            let boot = state.owned.holder().boot;
            let awaited = state.awaits(boot);
            let cleared = state.owned.clear(awaited, clock)?.is_some();
            let woken = if cleared {
                state.tree.new_log()?;
                state.taken = Taken::default();
                state.unhandled.clear();
                state.orphans.clear();
                state.unsynced.clear();
                state.by_id.clear();
                state.said = Position(0);
                state.ends += 1;
                self.stir(&mut state);
                std::mem::take(&mut state.parked)
            } else {
                Vec::new()
            };
            (cleared, woken)
        };
        woken.into_iter().for_each(|wake| wake());
        Ok(cleared)
    }

    /// With nothing lost and nothing unsent, after a link that ended because
    /// its id is spent: a new id, and a log that starts again. False:
    /// something is lost or unsent, or a request is still to be answered from
    /// the log.
    pub fn renew(&self) -> io::Result<bool> {
        let mut state = self.state();
        let holder = state.owned.holder();
        if holder.lost || !holder.entries.is_empty() {
            return Ok(false);
        }
        let boot = holder.boot;
        if state.awaits(boot) {
            return Ok(false);
        }
        // What is left is durable: it was kept for handles the old id's
        // server calls would have brought.
        state.owned.begin_again()?;
        state.tree.new_log()?;
        state.unhandled.clear();
        state.orphans.clear();
        state.unsynced.clear();
        state.by_id.clear();
        state.said = Position(0);
        self.stir(&mut state);
        Ok(true)
    }

    /// The time, and the platform's generation as it is now.
    pub fn clock(&self) -> Clock {
        let now = clock_gettime(ClockId::Boottime);
        let millis = u64::try_from(now.tv_sec).unwrap_or(0) * 1000
            + u64::try_from(now.tv_nsec).unwrap_or(0) / 1_000_000;
        Clock {
            now: Millis(millis),
            generation: self.counter.generation(),
        }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        probe::locked();
        lock(&self.state)
    }

    /// Tell whoever waits in [`Owner::wait`] that something may be due.
    pub(crate) fn stir(&self, state: &mut State) {
        state.changes += 1;
        // A signal is a system call. A waiter counts itself under this lock
        // and lets go of it only as it sleeps, so none is missed.
        if state.waiting > 0 {
            self.changed.notify_all();
        }
    }

    /// Ask the kernel about one call; a change it answers here is logged and
    /// shown. The kernel takes a grant back, asks for a sync and unlists a
    /// lock in a call, with no event: whoever waits in [`Owner::wait`] is woken
    /// when this one did.
    pub(crate) fn call(
        &self,
        state: &mut State,
        asked: Call,
        draft: Option<Draft<'_>>,
        clock: Clock,
    ) -> io::Result<Answer> {
        let owes = |h: &Holder| (h.given.total(), h.wanted, log_end(h), h.locks.len());
        let drained = |h: &Holder| h.grants.iter().filter(|g| g.drained).count();
        let ((given, wanted, end, locks), waited) =
            (owes(state.owned.holder()), drained(state.owned.holder()));
        // Looked at again here, the last step before a local answer: a call
        // that waited for the lock may have slept through a restore.
        let clock = Clock {
            generation: self.counter.again(clock.generation),
            ..clock
        };
        // The request is noted as unanswered before its entry is in the ring,
        // under this lock: nothing looks for one that has logged nothing.
        if let Some(draft) = &draft
            && draft.stamp.unique != 0
        {
            state.serving.requests.insert(draft.stamp.unique);
        }
        let answer = state.decide(asked, draft, clock)?;
        let now = owes(state.owned.holder());
        // A lock listed owes nothing; one unlisted may let a grant go.
        if (now.0, now.1, now.2) != (given, wanted, end)
            || now.3 < locks
            || drained(state.owned.holder()) != waited
        {
            self.stir(state);
        }
        Ok(answer)
    }

    /// [`Owned::behind`](crate::holder::Owned::behind).
    pub(crate) fn behind(&self, grants: &[GrantId]) -> io::Result<()> {
        let clock = self.clock();
        let mut state = self.state();
        state.owned.behind(grants, clock)?;
        self.stir(&mut state);
        Ok(())
    }

    /// What is owed to the server now.
    pub fn due(&self, clock: Clock) -> Vec<Due> {
        self.state().owned.due(clock)
    }

    /// The count [`Owner::wait`] waits to move.
    pub(crate) fn changes(&self) -> u64 {
        self.state().changes
    }

    /// Wake whoever waits in [`Owner::wait`] with nothing changed here.
    pub(crate) fn poke(&self) {
        self.stir(&mut self.state());
    }

    /// Wait until something may be due that was not at `seen`, or `most` has
    /// passed, and say what to pass next.
    pub fn wait(&self, seen: u64, most: Duration) -> u64 {
        let mut state = self.state();
        state.waiting += 1;
        let (mut state, _timed_out) = self
            .changed
            .wait_timeout_while(state, most, |state| state.changes == seen)
            .unwrap_or_else(PoisonError::into_inner);
        state.waiting -= 1;
        state.changes
    }

    /// Whether the platform resumed this machine and nobody has said yet
    /// whether it is a copy.
    pub fn unworded(&self) -> bool {
        let told = self.told.load(Ordering::Acquire);
        self.counter.again(told) != told
    }

    /// Look at the holder.
    pub fn holder<T>(&self, look: impl FnOnce(&Holder) -> T) -> T {
        look(self.state().owned.holder())
    }

    /// How far the log is.
    pub fn progress(&self) -> Progress {
        self.holder(|h| Progress {
            base: h.base,
            applied: h.applied,
            written: h.written,
        })
    }

    /// The oldest entry the log still has.
    pub fn first(&self) -> Option<Position> {
        let state = self.state();
        state.owned.ring().stamps().next().map(|s| s.position)
    }

    /// The entry at `position`, to send.
    pub fn entry(&self, position: Position) -> io::Result<Option<Entry>> {
        // Found under the lock, read and checked outside it: a program's
        // change does not wait for the sender's read.
        let found = self.state().owned.locate(position)?;
        found.map(|found| found.read()).transpose()
    }

    /// Take a message of the server or of the platform.
    pub fn event(&self, event: Event, clock: Clock) -> io::Result<Tell> {
        // A position or a write of ours ends no wait, and nor does a recall.
        let ends_waits = !matches!(
            event,
            Event::Position { .. }
                | Event::Written { .. }
                | Event::Wanted { .. }
                | Event::Recalled { .. }
        );
        let woke = matches!(event, Event::Woke { .. });
        let (tell, woken) = {
            let mut state = self.state();
            let before = state.owned.holder().losses;
            let had: Vec<(GrantId, Node)> = state
                .owned
                .holder()
                .grants
                .iter()
                .map(|g| (g.number, g.node.clone()))
                .collect();
            let event = state.heard(event);
            let tell = state.owned.event(event, clock)?;
            let after = state.owned.holder().losses;
            if after != before {
                state.taken.nodes.clear();
                state.lose_unsent()?;
                // Before the count is said, so that no open that goes on is
                // ever seen as lost; and after, for one made in between. Said
                // under the lock: a file opened from here on is not one of the
                // lost.
                state.spare(after);
                state.losses.store(after, Ordering::Release);
                state.spare(after);
                state.tree.forget_unsent();
                state.unhandled.clear();
                state.orphans.clear();
                state.by_id.clear();
                state.said = Position(0);
            }
            // What was lent under a grant that is gone, however it went.
            let grants = &state.owned.holder().grants;
            let mut ended = false;
            for (number, node) in had {
                if !grants.iter().any(|g| g.number == number) {
                    ended = true;
                    self.notices.forget(state.tree.listings_under(&node));
                }
            }
            if woke {
                let generation = state.owned.holder().generation;
                self.told.store(generation, Ordering::Release);
                self.forget_kept(&state);
            }
            state.release()?;
            // Names kept for a forgotten node were kept for its grant.
            if ended {
                let unused = state.tree.unused_nodes();
                state.drop_unwanted(unused)?;
            }
            self.stir(&mut state);
            let woken = if ends_waits {
                state.ends += 1;
                std::mem::take(&mut state.parked)
            } else {
                Vec::new()
            };
            (tell, woken)
        };
        woken.into_iter().for_each(|wake| wake());
        Ok(tell)
    }

    /// The server's instance, as HELLO said it. After another, the handles of
    /// creates not yet durable are asked again: they may not have survived.
    pub(crate) fn met(&self, instance: u64) {
        let mut state = self.state();
        let changed = state
            .instance
            .replace(instance)
            .is_some_and(|had| had != instance);
        if !changed {
            return;
        }
        let durable = state.owned.holder().base;
        let forgotten: Vec<(Position, NodeId)> = state
            .unsynced
            .iter()
            .filter(|(_, create)| forgets_handle(**create, durable, changed))
            .map(|(node, create)| (*create, *node))
            .collect();
        state.unhandled.extend(forgotten);
        // What the last instance said of positions is void.
        state.said = Position(0);
    }

    /// The server has taken the create at `position` and will never give a
    /// handle for it: it is not waited for.
    pub(crate) fn unnamed(&self, position: Position) {
        self.state().unhandled.remove(&position);
    }

    /// The server's handles of objects made here. When this returns they are
    /// kept in the memory file. A create repeated after a server crash makes
    /// another object: `replaced` is told the handle that was and the one that
    /// is, before the node is.
    pub fn handles(
        &self,
        made: &[(Made, Handle)],
        mut replaced: impl FnMut(&Handle, &Handle) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut state = self.state();
        for (id, handle) in made {
            let node = NodeId(id.0);
            if let Some(orphan) = state.orphans.get_mut(&node) {
                *orphan = Some(*handle);
            }
            let had = state.tree.handle(node);
            // Said of a node since evicted: nothing of it is left.
            if had != Some(*handle) && state.tree.attr(node).is_some() {
                if let Some(had) = had {
                    replaced(&had, handle)?;
                }
                state.tree.handled(node, *handle)?;
            }
            // Its create is found by where it is; only a create already
            // durable is searched for.
            match state.unsynced.get(&node).copied() {
                Some(create) => drop(state.unhandled.remove(&create)),
                None => state.unhandled.retain(|_, waiting| *waiting != node),
            }
        }
        // What a handle held back is applied now.
        let applied = state.owned.holder().applied;
        let said = state.said;
        if said > applied {
            let upto = state.bounded(said);
            state.owned.event(Event::Position { upto }, self.clock())?;
        }
        state.release()?;
        self.stir(&mut state);
        Ok(())
    }
}

impl State {
    fn answered(&mut self, unique: u64) -> Answered {
        self.serving.requests.remove(&unique);
        let released = self.release();
        let lost = self.owned.holder().lost;
        Answered { lost, released }
    }

    /// `said`, as far as the holder may take it.
    fn bounded(&self, said: Position) -> Position {
        let first = self.unhandled.keys().next().copied();
        heard(said, self.owned.holder().base, first)
    }

    /// The server's word on how far the log is, as the holder takes it.
    fn heard(&mut self, event: Event) -> Event {
        match event {
            Event::Position { upto } => {
                self.said = self.said.max(upto);
                Event::Position {
                    upto: self.bounded(upto),
                }
            }
            Event::Synced { upto } => Event::Synced {
                upto: self.bounded(upto),
            },
            // The server begins again from here: what it said before is void.
            // It gives this to a new boot only once all it applied is durable,
            // and every mount takes a new boot number: nothing up to here is
            // sent again, so no handle of it is waited for.
            Event::Greeted { boot, upto } => {
                self.said = upto;
                Event::Greeted { boot, upto }
            }
            other => other,
        }
    }

    /// Show a change the ring holds, and hold the ring for a handle it needs.
    fn show(
        &mut self,
        position: Position,
        node: NodeId,
        time: Time,
        change: &Change<'_>,
    ) -> io::Result<()> {
        self.tree.apply(position, node, time, change)?;
        self.names_by_id(position, change);
        if matches!(change, Change::Create { .. }) {
            self.unsynced.insert(node, position);
            // A record may hold the handle an earlier instance gave: the one
            // that answers says it again.
            self.unhandled.insert(position, node);
        }
        Ok(())
    }

    /// Keep the create of each object the entry at `position` names by id.
    fn names_by_id(&mut self, position: Position, change: &Change<'_>) {
        for node in named_ids(change).into_iter().flatten() {
            if let Some(&create) = self.unsynced.get(&node) {
                self.by_id.entry(create).or_insert((node, position)).1 = position;
            }
        }
    }

    /// The log is lost: each file with a change the server does not hold
    /// durably, and each folder with such a change of its names, has an error
    /// nobody has seen.
    fn lose_unsent(&mut self) -> io::Result<()> {
        let durable = self.owned.holder().base;
        let stamps = self.owned.ring().stamps();
        let unsent = stamps.filter(|stamp| stamp.position > durable);
        let unsent: Vec<(Position, NodeId)> = unsent.map(|s| (s.position, s.node)).collect();
        for (position, node) in unsent {
            // Where its names cannot be read, every folder of it is told.
            let unread = |e: io::Error| {
                crate::log(format_args!(
                    "LOST: change {} cannot be read: {e}",
                    position.0
                ));
            };
            let entry = self.owned.entry(position).map_err(unread).ok().flatten();
            let change = entry.as_ref().map(|entry| entry.change().map_err(unread));
            let change = change.and_then(Result::ok).map(|(_, change)| change);
            // What else an unreadable change touched is not known.
            self.taken.all |= change.is_none();
            self.tree.lose_change(node, change, &mut self.taken.nodes)?;
        }
        Ok(())
    }

    /// The loss that made the count `losses` took only the opens of what it
    /// touched and the holders of lost locks: every other goes on. One the
    /// server does not have is given to it at its next use, as after any grant
    /// that went. A successor that finds a loss spares nothing.
    fn spare(&self, losses: u64) {
        let Some(client) = &self.client else { return };
        client.spare(losses, |of| match of {
            // Made here and not yet named: there is nothing to open again.
            Of::Node(node) => self.taken.has(node) || self.tree.handle(node).is_none(),
            Of::Handle(handle) => {
                let node = <[u8; 16]>::try_from(handle)
                    .ok()
                    .and_then(|handle| self.tree.of_handle(Handle(handle)));
                self.taken.all || node.is_some_and(|node| self.taken.has(node))
            }
        });
    }

    /// Whether the latest loss took a change of `node`.
    pub(crate) fn took(&self, node: NodeId) -> bool {
        self.taken.has(node)
    }

    /// [`Owner::call`] without the wake, which only it gives.
    fn decide(
        &mut self,
        asked: Call,
        draft: Option<Draft<'_>>,
        clock: Clock,
    ) -> io::Result<Answer> {
        let answer = self.owned.call(asked, draft, clock)?;
        if let (Answer::Local, Some(draft)) = (answer, draft) {
            let position = log_end(self.owned.holder());
            self.show(position, draft.stamp.node, draft.time, &draft.change)?;
            probe::at(Point::Shown, draft.stamp.unique);
        }
        Ok(answer)
    }

    /// Whether a request is still to be answered from an entry of boot `boot`.
    fn awaits(&self, boot: Boot) -> bool {
        let mut stamps = self.owned.ring().stamps();
        stamps.any(|s| self.serving.awaits(boot, s))
    }

    /// Whether what the log held up to `upto`, when there had been `losses`
    /// losses, is durable at the server: a loss since took it.
    pub(crate) fn saved_since(&self, upto: Position, losses: u64) -> Saved {
        match gone(losses, self.owned.holder().losses) {
            true => Saved::Lost,
            false => self.owned.saved(upto),
        }
    }

    /// [`State::saved_since`] of what a call waits for: what it `noted` when it
    /// first asked, else all that is logged now.
    pub(crate) fn saving(&self, noted: Option<(Position, u64)>) -> (Position, u64, Saved) {
        let holder = self.owned.holder();
        let (upto, losses) = noted.unwrap_or_else(|| (log_end(holder), holder.losses));
        (upto, losses, self.saved_since(upto, losses))
    }

    /// How many objects made here the server has given no handle for.
    pub(crate) fn unmade(&self) -> u64 {
        let nodes = self.unhandled.values();
        nodes.filter(|n| self.tree.handle(**n).is_none()).count() as u64
    }

    /// How the entry at `at` names `node`.
    pub(crate) fn naming(&self, node: NodeId, at: Position) -> Naming {
        let create = self.unsynced.get(&node).copied();
        let read = create.is_some_and(|c| !self.unhandled.contains_key(&c));
        naming(create, self.owned.holder().base, read, at)
    }

    /// The server's handle of `node`, as far as this worker has one.
    pub(crate) fn handle(&self, node: NodeId) -> Option<Handle> {
        let orphan = || self.orphans.get(&node).copied().flatten();
        self.tree.handle(node).or_else(orphan)
    }

    /// The handle that names `node` in anything sent, if one may yet.
    pub(crate) fn named(&self, node: NodeId) -> Option<Handle> {
        let handle = self.handle(node);
        handle.filter(|_| self.naming(node, Position(u64::MAX)) == Naming::Handle)
    }

    /// Whether `node` was made by a create not yet durable whose handle is
    /// still to be read.
    pub(crate) fn awaits_handle(&self, node: NodeId) -> bool {
        let create = self.unsynced.get(&node);
        let durable = self.owned.holder().base;
        create.is_some_and(|c| *c > durable && self.unhandled.contains_key(c))
    }

    /// The nodes of the creates whose handle is to be read, in the log's order:
    /// those waited for, and those only an unsent entry's id still needs.
    pub(crate) fn unfound(&self) -> Vec<NodeId> {
        let mut wanted = self.unhandled.clone();
        for (create, (node, _)) in &self.by_id {
            if self.handle(*node).is_none() {
                wanted.insert(*create, *node);
            }
        }
        wanted.into_values().collect()
    }

    /// The id of the object the next entry of the log makes.
    pub(crate) fn next_made(&self) -> NodeId {
        // A log begun again numbers from where the server says: never an id
        // that still names something.
        let position = self.next_position();
        let mut era = self.owned.holder().losses;
        loop {
            let id = crate::tree::made(era, position);
            if self.tree.attr(id).is_none() {
                return id;
            }
            era = era.wrapping_add(1);
        }
    }

    /// The position the next entry of the log takes.
    pub(crate) fn next_position(&self) -> Position {
        Position(log_end(self.owned.holder()).0 + 1)
    }

    /// What to pass to [`State::park`] after an answer that says to wait.
    pub(crate) fn ends(&self) -> u64 {
        self.ends
    }

    /// Have `wake` run at the next event that may end a wait, or give it back
    /// to be run now if one came since `seen`.
    pub(crate) fn park(&mut self, seen: u64, wake: Wake) -> Option<Wake> {
        if self.ends == seen {
            self.parked.push(wake);
            None
        } else {
            Some(wake)
        }
    }

    /// Unlink what the server holds durably and nothing here still needs.
    fn release(&mut self) -> io::Result<()> {
        let durable = self.owned.holder().base;
        // Only what became durable can leave, and a create is logged past
        // what is: looked through when that moved.
        if self.swept != durable {
            self.swept = durable;
            self.unsynced.retain(|_, create| *create > durable);
            self.unhandled.retain(|create, _| waits(*create, durable));
            // Named by id in nothing that will be sent again.
            self.by_id.retain(|_, (_, last)| *last > durable);
        }
        // The first create that stays: its handle is waited for, or an entry
        // to be sent still names it by id.
        let waited = self.unhandled.keys().next();
        let needed = self.by_id.keys().next();
        let stays = waited.into_iter().chain(needed).min().copied();
        let serving = &self.serving;
        let boot = self.owned.holder().boot;
        let tree = &mut self.tree;
        let awaited = |stamp: &Stamp| serving.awaits(boot, stamp);
        self.owned.release(stays, awaited, |leaving| match leaving {
            Leaving::Write {
                stamp,
                time,
                offset,
                end,
            } => Ok(tree.lay_write(stamp.position, stamp.node, time, offset, end)?),
            Leaving::Read(entry) => {
                let (time, change) = entry.change()?;
                Ok(tree.lay(entry.stamp.position, entry.stamp.node, time, &change)?)
            }
        })
    }
}
