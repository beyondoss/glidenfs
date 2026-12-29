//! The one place the server holds protocol state. `glidenfs_state::State`
//! decides; this locks it, runs what it plans, parks and wakes, and releases
//! what it lets go of after the lock is dropped.
//!
//! A request's path: [`Core::admit`], [`Core::run`] for each operation that
//! touches shared state, then [`Core::complete`] before the reply is sent.
//!
//! What may be locked under the state lock: ARCHITECTURE.md, "Lock order".

use crate::{
    account::Account,
    digest::Digest,
    fence::Fence,
    report::report,
    session::callback::{Backchannels, Callback},
    status,
    sync::{Held, Rank, Ranked},
    volume::{data::Descriptor, records::Records},
    xdr::{Result, Status},
};
use glidenfs_kernels::{
    admission::Principal,
    session_replay::{self as replay, IDENTITY_BYTES, Identity},
};
use glidenfs_state::{
    self as state, Channel, ClientId, Conn, Done, Entry, Flags, Handle, Host, Limits, Op, Outcome,
    Plan, RequestId, Res, SessionId, State, Turn, View, Work,
};
use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    io,
    ops::Deref,
    sync::{
        Arc, Condvar, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Operations parked since the process started, so a wire test can tell that a
/// claim made one wait. Fixture builds only.
#[cfg(feature = "fixture")]
static PARKED: AtomicU64 = AtomicU64::new(0);

/// How many operations have been parked. Fixture builds only.
#[cfg(feature = "fixture")]
pub fn fixture_parked_requests() -> u64 {
    PARKED.load(Ordering::Relaxed)
}

/// How often the state lock is tried before its taker sleeps: the smallest
/// count measured to give most of the gain (20 gave half of it; 150 and 300
/// gave no more).
const LOCK_TRIES: u32 = 60;
/// Spin-loop hints between two tries, so the lock's cache line is left to the
/// holder for a moment.
const PAUSES_PER_TRY: u32 = 4;

/// How often a parked operation looks at its volume's fence: whoever was to
/// give its turn may be what panicked, and nothing wakes it for that.
const PARK_LOOK: Duration = Duration::from_millis(100);
/// How long a parked operation waits before it is told to retry (DELAY).
const PARK_DEADLINE: Duration = Duration::from_secs(10);

/// The server's side of [`state::Types`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Server {}

/// An object's handle bytes as State names it: files and directories alike.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct ObjectId {
    len: u8,
    bytes: [u8; 16],
}

impl ObjectId {
    /// `None` when `id` is longer than any handle this server issues.
    pub(crate) fn new(id: &[u8]) -> Option<Self> {
        let mut bytes = [0; 16];
        crate::xdr::copy(bytes.get_mut(..id.len())?, id)?;
        let len = u8::try_from(id.len()).ok()?;
        Some(Self { len, bytes })
    }
}

impl Deref for ObjectId {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

impl state::Types for Server {
    type Object = ObjectId;
    type Name = Vec<u8>;
    type Fd = Arc<Descriptor>;
    type Reply = Arc<[u8]>;
    type Callback = Arc<Callback>;
}

// State compares and stores descriptors and callbacks and nothing else, so
// each one is itself and equal to no other.
macro_rules! by_address {
    ($($name:ty),*) => {$(
        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                std::ptr::eq(self, other)
            }
        }
        impl Eq for $name {}
        impl Hash for $name {
            fn hash<H: Hasher>(&self, hasher: &mut H) {
                std::ptr::hash(self, hasher);
            }
        }
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    )*};
}
by_address!(Descriptor, Callback);

/// The disk work behind one operation's plans (`Work::Lookup`, `OpenFile`,
/// `Read`, `Write` and so on): the caller of [`Core::run`] captures the
/// operation's arguments and reply buffer in it, and keeps its own errno. The
/// recovery records never reach it.
pub(crate) type Disk<'a> = dyn FnMut(Work<Server>) -> Done<Server> + 'a;

/// One export's protocol state, and the only way to it.
pub(crate) struct Core {
    state: Ranked<State<Server>>,
    /// The recovery records on disk; `None` without recovery.
    records: Option<Ranked<Records>>,
    /// Ends this export alone if a request of it panics.
    fence: Arc<Fence>,
    /// Callback channels and their slot windows, by session.
    pub(crate) backchannels: Backchannels,
    /// Turns for parked requests.
    mail: Ranked<HashMap<RequestId, Turn<Server>>>,
    arrived: Condvar,
    /// The origin of State's clock, whose unit is one second.
    start: OnceLock<Instant>,
    /// The last second [`Core::tick`] ran.
    ticked: AtomicU64,
    /// Where State's clock starts: a resumed one goes on from its stop.
    since: u64,
    /// What a test does to State's clock.
    clock: crate::seam::Clock,
    /// Digests the tails of this instance's requests.
    digest: Digest,
    /// OPENs answered DQUOT: the export's open table was full.
    open_refused: crate::report::Counter,
    /// Refusals by State's other full tables: client places, lock stateids,
    /// ranges.
    places_refused: crate::report::Counter,
    locks_refused: crate::report::Counter,
    ranges_refused: crate::report::Counter,
    /// What the volume holds of the machine, which says what State may add.
    account: OnceLock<Arc<Account>>,
}

/// What [`Core::admit`] says.
pub(crate) enum Admission {
    /// Run its operations, then [`Core::complete`] it. The flags are
    /// `sr_status_flags` as they are now, without the backchannel's bits.
    Run(Running, Flags),
    /// A retry: send the cached reply.
    Replay { reply: Arc<[u8]>, flags: Flags },
    /// A retry of a request whose reply was not cached.
    Uncached(Flags),
    /// SEQUENCE's status, or a lone operation's. Nothing changed.
    Refused(Status),
}

/// An admitted request. It holds its slot and its client's lease. Dropped
/// without [`Core::complete`], it records that its sequence ID was spent.
pub(crate) struct Running {
    core: Arc<Core>,
    handle: Option<Handle>,
    admitted: Option<state::Admitted>,
    sequence: Option<state::Sequence>,
}

impl Running {
    /// The session's client; `None` for a request without SEQUENCE.
    pub(crate) fn client(&self) -> Option<ClientId> {
        self.admitted.map(|a| a.client)
    }

    /// SEQUENCE's arguments.
    pub(crate) fn sequence(&self) -> Option<state::Sequence> {
        self.sequence
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // A request unwinding answers nothing: its volume is being fenced,
        // and a second panic here would end the process.
        if let Some(handle) = self.handle.take()
            && !std::thread::panicking()
        {
            self.core.answer(handle, None);
        }
    }
}

impl Core {
    /// `records` is what the previous instance left; without it nothing can
    /// be reclaimed. Grace ends one lease after the clock starts. `seed` is
    /// the first change value of this instance.
    /// `members` are the principals the grant admits: a record of anyone else
    /// is off the disk before this returns.
    pub(crate) fn new(
        limits: Limits,
        mut records: Option<Records>,
        members: &[Principal],
        seed: u64,
        digest_key: [u8; 32],
    ) -> io::Result<Arc<Self>> {
        let recovery = records
            .as_mut()
            .map(|r| r.recovery(limits.lease, members))
            .transpose()?;
        let state = State::new(limits, recovery, seed);
        Ok(Self::around(state, records, 0, digest_key))
    }

    /// The same around the State a clean stop saved, whose clock goes on from
    /// `since`: no grace period, and the records are what was resumed. Time
    /// the server was down is not counted against any lease.
    pub(crate) fn resumed(
        resumed: state::Resumed<Server>,
        mut records: Records,
        since: u64,
        digest_key: [u8; 32],
    ) -> Option<Arc<Self>> {
        // On disk before anything is served.
        records.keep(&resumed.records).ok()?;
        Some(Self::around(
            resumed.state,
            Some(records),
            since,
            digest_key,
        ))
    }

    fn around(
        state: State<Server>,
        records: Option<Records>,
        since: u64,
        digest_key: [u8; 32],
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Ranked::new(Rank::State, state),
            since,
            records: records.map(|records| Ranked::new(Rank::Leaf, records)),
            fence: Arc::default(),
            backchannels: Backchannels::default(),
            mail: Ranked::new(Rank::Leaf, HashMap::new()),
            arrived: Condvar::new(),
            start: OnceLock::new(),
            ticked: AtomicU64::new(0),
            clock: Default::default(),
            digest: Digest::new(digest_key),
            open_refused: crate::report::Counter::new(),
            places_refused: crate::report::Counter::new(),
            locks_refused: crate::report::Counter::new(),
            ranges_refused: crate::report::Counter::new(),
            account: OnceLock::new(),
        })
    }

    /// Tell the operator a table of State refused for want of room.
    fn refused_full(&self, table: state::Table) {
        let (counter, name, why) = match table {
            state::Table::ClientPlaces => (
                &self.places_refused,
                "client_places_refused",
                "every client record is a client's",
            ),
            state::Table::Opens => (
                &self.open_refused,
                "open_table_refused",
                "no record left for an open file",
            ),
            state::Table::LockStates => (
                &self.locks_refused,
                "lock_table_refused",
                "no record left for a lock owner",
            ),
            state::Table::Ranges => (
                &self.ranges_refused,
                "range_table_refused",
                "no record left for a locked range",
            ),
        };
        counter.bump(name, &why);
    }

    /// The name State knows the client of `co_ownerid` by.
    pub(crate) fn owner(&self, co_ownerid: &[u8]) -> Result<Vec<u8>> {
        Ok(match &self.records {
            Some(records) => crate::sync::lock(records)?.owner(co_ownerid),
            None => co_ownerid.to_vec(),
        })
    }

    /// What a slot keeps of a request to tell a retry from a new one.
    pub(crate) fn identity(&self, request: &[u8]) -> Result<Identity> {
        let rest = match request.get(IDENTITY_BYTES..) {
            Some(tail) => self.digest.of(tail).ok_or(status::SERVERFAULT)?,
            None => 0,
        };
        Ok(replay::identity(request, rest))
    }

    /// Digest as a CPU without carry-less multiplication would; `false` if
    /// the core is already shared.
    #[cfg(test)]
    pub(crate) fn use_fallback_digest_for_test(self: &mut Arc<Self>) -> bool {
        let core = Arc::get_mut(self);
        core.map(|core| core.digest = Digest::Blake3([0; 32]))
            .is_some()
    }

    fn now(&self) -> u64 {
        let now = self.start.get_or_init(Instant::now).elapsed().as_secs();
        self.clock.read(self.since.saturating_add(now))
    }

    pub(crate) fn fence(&self) -> &Arc<Fence> {
        &self.fence
    }

    /// What a clean stop keeps; `None` when the export is not at rest.
    pub(crate) fn image(&self) -> Option<state::Image<ObjectId>> {
        let now = self.now();
        let state = self.lock()?;
        // Memory a panic left is never saved: the next instance reads the
        // disk.
        if self.fence.down() {
            return None;
        }
        state.image(now, |pin| pin.unlinked())
    }

    /// State is half updated if a holder panicked: the export is then fenced
    /// and `None` answers every later taker, who refuses what it was asked.
    ///
    /// A holder is done in a microsecond or two, less than sleeping and being
    /// woken costs, so try for a while before sleeping. Without this, 64
    /// writers on one connection kept its reader, which takes the lock for
    /// every request, asleep behind the workers. The bound keeps what is
    /// wasted on a holder that was preempted to about what the sleep it put
    /// off would have cost.
    fn lock(&self) -> Option<Held<MutexGuard<'_, State<Server>>>> {
        let mut state = self.lock_state()?;
        // Before every step: what it may add is what the machine lends now.
        if let Some(account) = self.account.get() {
            let growth = account.growth(state.footprint(), state.handles());
            state.set_growth(growth);
        }
        Some(state)
    }

    /// Draw what State keeps from `account`. Once, before the first request.
    pub(crate) fn charge_to(&self, account: Arc<Account>) {
        // A second account would mean a second instance on one Core.
        let _ = self.account.set(account);
    }

    fn lock_state(&self) -> Option<Held<MutexGuard<'_, State<Server>>>> {
        for _ in 0..LOCK_TRIES {
            // Poisoned is for the blocking path below to report.
            if let Ok(state) = self.state.try_lock() {
                return Some(state);
            }
            for _ in 0..PAUSES_PER_TRY {
                std::hint::spin_loop();
            }
        }
        let state = crate::sync::lock(&self.state);
        if state.is_err() {
            self.fence
                .trip(&"a panic left the protocol state half changed");
        }
        state.ok()
    }

    /// What State says of its own, or `otherwise` once it is not to be read.
    fn state<R>(&self, otherwise: R, read: impl FnOnce(&mut State<Server>) -> R) -> R {
        self.lock().map_or(otherwise, |mut state| read(&mut state))
    }

    fn drive(
        &self,
        disk: Option<&mut Disk<'_>>,
        id: Option<RequestId>,
        call: impl FnOnce(&mut State<Server>, u64) -> Outcome<Server>,
    ) -> Option<Res<Server>> {
        state::drive(&mut Run { core: self, disk }, id, call)
    }

    /// SEQUENCE, or the framing of a request without one. Leases are looked at
    /// first, at most once a second. `refuse_run` sees the session's fore
    /// channel and says why a request that would run must not
    /// (`Sequence::refuse_run`).
    pub(crate) fn admit(
        self: &Arc<Self>,
        mut arrival: state::Arrival,
        refuse_run: impl FnOnce(Channel) -> Option<state::Status>,
    ) -> Admission {
        self.tick_if_due();
        let session = arrival.sequence.map(|s| s.session);
        let mut answer = None;
        let mut flags = Flags::default();
        let mut sequence = None;
        self.drive(None, None, |state, now| {
            if let (Some(seq), Some(view)) = (
                arrival.sequence.as_mut(),
                session.and_then(|id| state.session(id)),
            ) {
                seq.refuse_run = refuse_run(view.fore);
            }
            sequence = arrival.sequence;
            let (admission, outcome) = state.admit(now, arrival);
            if let state::Admission::Run(handle, _) = &admission {
                flags = state.status_flags(handle);
            }
            answer = Some(admission);
            outcome
        });
        match answer {
            Some(state::Admission::Run(handle, admitted)) => Admission::Run(
                Running {
                    core: Arc::clone(self),
                    handle: Some(handle),
                    admitted,
                    sequence,
                },
                flags,
            ),
            Some(state::Admission::Replay { reply, flags }) => Admission::Replay { reply, flags },
            Some(state::Admission::Uncached(flags)) => Admission::Uncached(flags),
            Some(state::Admission::Refused(status)) => Admission::Refused(wire(status)),
            None => Admission::Refused(status::SERVERFAULT),
        }
    }

    /// The periodic scan, unless this second already had one.
    pub(crate) fn tick_if_due(&self) {
        if self.ticked.load(Ordering::Relaxed) != self.now() {
            self.tick();
        }
    }

    /// One operation on shared state. `Err` is the status State decided for a
    /// failed operation; `Ok` carries a success or LOCK's `Res::Denied`.
    /// With `no_wait`, a request State parks is withdrawn instead, `no_wait`
    /// marked and DELAY answered, which the caller discards: it holds and
    /// waits for nothing, and its COMPOUND runs again on a thread that may.
    pub(crate) fn run(
        &self,
        running: &Running,
        op: Op<Server>,
        no_wait: Option<&std::cell::Cell<bool>>,
        disk: &mut Disk<'_>,
    ) -> Result<Res<Server>> {
        let handle = running.handle.as_ref().ok_or(status::SERVERFAULT)?;
        let id = handle.id();
        // A clock that cannot be moved on has reached its deadline.
        let start = Instant::now();
        let deadline = start.checked_add(PARK_DEADLINE).unwrap_or(start);
        let mut res = self.drive(Some(&mut *disk), Some(id), |state, now| {
            state.operation(now, handle, op)
        });
        #[cfg(feature = "fixture")]
        if res.is_none() {
            PARKED.fetch_add(1, Ordering::Relaxed);
        }
        // `timeout` ends only a request that still waits. One another step
        // has moved since answers nothing here: its turn is in the mail.
        if res.is_none()
            && let Some(no_wait) = no_wait
            && self
                .drive(Some(&mut *disk), Some(id), |state, now| {
                    state.timeout(now, id)
                })
                .is_some()
        {
            no_wait.set(true);
            return Err(status::DELAY);
        }
        // A volume parks only so many at once; the next one is told to wait.
        let _parked = if res.is_none() {
            let parked = crate::rpc::park();
            if parked.is_none()
                && self
                    .drive(Some(&mut *disk), Some(id), |state, now| {
                        state.timeout(now, id)
                    })
                    .is_some()
            {
                return Err(status::DELAY);
            }
            parked
        } else {
            None
        };
        loop {
            match res {
                Some(Res::Failed(status)) => {
                    return Err(wire(status));
                }
                Some(done) => return Ok(done),
                None => {}
            }
            res = match self.await_turn(id, deadline)? {
                Some(Turn::Done(done)) => Some(done),
                Some(Turn::Run(Plan { ticket, work })) => {
                    let done = Run {
                        core: self,
                        disk: Some(&mut *disk),
                    }
                    .work(work);
                    self.drive(Some(&mut *disk), Some(id), |state, now| {
                        state.finished(now, ticket, done)
                    })
                }
                None => self.drive(Some(&mut *disk), Some(id), |state, now| {
                    state.timeout(now, id)
                }),
            };
        }
    }

    /// The turn another request's step left for `id`; `None` at `deadline`.
    /// Past it, the wait goes on in short steps: the operation may have a plan
    /// running, which no timeout cancels.
    fn await_turn(&self, id: RequestId, deadline: Instant) -> Result<Option<Turn<Server>>> {
        let mut mail = crate::sync::lock(&self.mail)?;
        loop {
            // Whoever was to give this turn may be what panicked.
            if self.fence.down() {
                return Err(status::SERVERFAULT);
            }
            if let Some(turn) = mail.remove(&id) {
                return Ok(Some(turn));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = if left.is_zero() {
                PARK_LOOK
            } else {
                left.min(PARK_LOOK)
            };
            let (next, timed_out) = mail
                .wait_timeout(&self.arrived, wait)
                .ok_or(status::SERVERFAULT)?;
            mail = next;
            if timed_out && Instant::now() >= deadline {
                return Ok(mail.remove(&id));
            }
        }
    }

    /// The request is answered: record the reply in its slot and give up the
    /// slot and the lease. Call it BEFORE sending. `reply` is what a retry
    /// gets; `None` when the slot keeps none.
    pub(crate) fn complete(&self, mut running: Running, reply: Option<Arc<[u8]>>) {
        if let Some(handle) = running.handle.take() {
            self.answer(handle, reply);
        }
    }

    fn answer(&self, handle: Handle, reply: Option<Arc<[u8]>>) {
        self.drive(None, None, |state, now| state.complete(now, handle, reply));
    }

    /// The periodic scan: leases, courtesy and grace.
    pub(crate) fn tick(&self) {
        self.ticked.store(self.now(), Ordering::Relaxed);
        self.drive(None, None, |state, now| {
            // A wire test shortens the lease of a running server.
            #[cfg(feature = "fixture")]
            state.set_lease(crate::lease::lease_units());
            state.tick(now)
        });
    }

    /// [`State::made_outside`], told once the disk has changed.
    pub(crate) fn made_outside(&self, moved: &[state::Moved<ObjectId>]) {
        self.drive(None, None, |state, now| state.made_outside(now, moved));
    }

    /// The client of a live session and who made it.
    pub(crate) fn session_client(&self, session: SessionId) -> Option<(ClientId, Principal)> {
        self.state(None, |state| state.session_client(session))
    }

    /// A request the server makes in `client`'s name, for what an owner's
    /// call asks of State: it holds the client's lease until dropped.
    pub(crate) fn admit_own(
        self: &Arc<Self>,
        client: ClientId,
        conn: Conn,
        caller: state::Caller,
    ) -> Result<Running> {
        self.tick_if_due();
        let arrival = state::Arrival {
            conn,
            caller,
            // Only a slot compares requests.
            identity: self.identity(&[])?,
            bytes: 0,
            ops: 1,
            sequence: None,
        };
        let handle = self
            .lock()
            .ok_or(status::SERVERFAULT)?
            .admit_own(client, arrival)
            .map_err(wire)?;
        Ok(Running {
            core: Arc::clone(self),
            handle: Some(handle),
            admitted: Some(state::Admitted {
                client,
                fore: Channel::default(),
            }),
            sequence: None,
        })
    }

    /// The file and stateid of the open `client` made under `owner`.
    pub(crate) fn open_under(
        &self,
        client: ClientId,
        owner: &[u8],
    ) -> Option<(ObjectId, state::StateId)> {
        self.state(None, |state| state.open_under(client, owner))
    }

    /// Whether `client` holds folders as an owner.
    pub(crate) fn set_owner(&self, client: ClientId, owner: bool) {
        self.state((), |state| state.set_owner(client, owner));
    }

    pub(crate) fn client_gone(&self, client: ClientId) -> bool {
        self.state(false, |state| state.client_gone(client))
    }

    /// Its lease ran out, or its record is gone.
    pub(crate) fn client_lapsed(&self, client: ClientId) -> bool {
        self.state(false, |state| state.client_lapsed(client))
    }

    pub(crate) fn client_revoked(&self, client: ClientId) -> bool {
        self.state(true, |state| state.client_revoked(client))
    }

    /// Every object another client than `client` has open or locked. Never
    /// empty for want of State: a grant is decided on it.
    pub(crate) fn held_by_others(&self, client: ClientId) -> Result<Vec<ObjectId>> {
        let state = self.lock().ok_or(status::SERVERFAULT)?;
        Ok(state.held_by_others(client))
    }

    /// Whether clients may still be reclaiming.
    pub(crate) fn in_grace(&self) -> bool {
        let now = self.now();
        self.state(true, |state| state.in_grace(now))
    }

    /// A CREATE_SESSION made or replayed `session`: give it a callback channel
    /// if it is still there.
    pub(crate) fn open_backchannel(&self, session: SessionId, highest_slot: u32) {
        let Some(state) = self.lock() else {
            return;
        };
        if let Some(view) = state.session(session) {
            self.backchannels.open(
                session,
                view.client,
                Arc::clone(view.callback),
                view.back,
                highest_slot,
            );
        }
    }

    /// The pin and kind of a resident object.
    pub(crate) fn view(&self, object: ObjectId) -> Option<View<Server>> {
        self.state(None, |state| state.view(object))
    }

    /// The change attribute. Read it before what it speaks for.
    pub(crate) fn change_of(&self, object: ObjectId) -> u64 {
        self.state(0, |state| state.change_of(object))
    }

    /// `read` an object's attributes with the change value that speaks for
    /// them (`State::report_change`).
    pub(crate) fn settled<R>(
        &self,
        object: ObjectId,
        mut read: impl FnMut() -> Result<R>,
    ) -> Result<(u64, R)> {
        loop {
            let (change, busy) = self
                .lock()
                .ok_or(status::SERVERFAULT)?
                .report_change(object);
            let attributes = read()?;
            if busy || self.state(true, |state| state.still_speaks_for(object, change)) {
                return Ok((change, attributes));
            }
        }
    }

    /// As [`Core::settled`], for attributes `read` may already have taken: an
    /// object still at `seed` has not changed, so they are its own.
    pub(crate) fn settled_from<R>(
        &self,
        object: ObjectId,
        seed: u64,
        mut read: impl FnMut() -> Result<R>,
    ) -> Result<(u64, R)> {
        let (change, busy) = self
            .lock()
            .ok_or(status::SERVERFAULT)?
            .report_change(object);
        if change == seed && !busy {
            return Ok((change, read()?));
        }
        // What was taken before the value was read may be older than it.
        drop(read()?);
        self.settled(object, read)
    }

    /// Tell State what a lookup in `dir`, seen at `token`, found.
    pub(crate) fn found(
        &self,
        running: &Running,
        dir: ObjectId,
        token: u64,
        name: &[u8],
        entry: Entry<Server>,
    ) -> Result<()> {
        let handle = running.handle.as_ref().ok_or(status::SERVERFAULT)?;
        let (result, outcome) = self
            .lock()
            .ok_or(status::SERVERFAULT)?
            .found(handle, dir, token, name, entry);
        drop(outcome);
        result.map_err(wire)
    }

    /// Take before asking the file system for an object by its handle.
    pub(crate) fn stamp(&self) -> u64 {
        self.state(0, |state| state.stamp())
    }

    /// [`State::admit_reopened`] of what the open helper gave.
    pub(crate) fn admit_reopened(
        &self,
        running: &Running,
        stamp: u64,
        entry: Entry<Server>,
    ) -> Result<()> {
        let handle = running.handle.as_ref().ok_or(status::SERVERFAULT)?;
        let (result, outcome) = self
            .lock()
            .ok_or(status::SERVERFAULT)?
            .admit_reopened(handle, stamp, entry);
        drop(outcome);
        result.map_err(wire)
    }

    /// Admit the export's root, which is never given up.
    pub(crate) fn root(&self, entry: Entry<Server>) -> Result<()> {
        let who = glidenfs_kernels::admission::Principal::Peer(0);
        let (result, outcome) = self.lock().ok_or(status::SERVERFAULT)?.root(&who, entry);
        drop(outcome);
        result.map_err(wire)
    }

    /// The witnesses of writes no flush has covered, for shutdown.
    pub(crate) fn unflushed(&self) -> Vec<Arc<Descriptor>> {
        self.state(Vec::new(), |state| state.unflushed())
    }

    /// Whether a client holds the export ([`State::busy`]).
    pub(crate) fn busy(&self) -> bool {
        self.state(true, |state| state.busy())
    }

    /// A flush, an undo or a record write failed: nothing may report success.
    pub(crate) fn fenced(&self) -> bool {
        self.state(true, |state| state.fenced())
    }

    /// What grace alone answers this request's client, for new state or a
    /// reclaim: the OPEN claims refused without asking State for anything.
    pub(crate) fn grace_refusal(&self, running: &Running, reclaim: bool) -> Option<Status> {
        let client = running.client()?;
        let now = self.now();
        self.state(Some(status::SERVERFAULT), |state| {
            state.grace_refusal(now, client, reclaim).map(wire)
        })
    }

    /// Whether the request's client holds the write open that made `file`
    /// read-only.
    pub(crate) fn wrote_read_only(&self, running: &Running, file: ObjectId) -> bool {
        running.client().is_some_and(|client| {
            self.state(false, |state| {
                state.open_for_write(client, file, |fd| fd.made_read_only())
            })
        })
    }

    /// Whether an open now would first write this client's recovery record.
    pub(crate) fn records_first(&self, running: &Running) -> bool {
        let now = self.now();
        running
            .client()
            .is_some_and(|client| self.state(false, |state| state.records_first(now, client)))
    }

    /// Whether no slot of `session` above `highest` runs; with `release`,
    /// give those slots' memory back (CB_RECALL_SLOT).
    pub(crate) fn recall_slots(&self, session: SessionId, highest: u32, release: bool) -> bool {
        let Some((idle, replies)) = self
            .lock()
            .map(|mut state| state.recall_slots(session, highest, release))
        else {
            return false;
        };
        drop(replies);
        idle
    }

    /// The client answered on a session's backchannel (§8.3).
    pub(crate) fn renew(&self, session: SessionId) {
        let now = self.now();
        self.state((), |state| state.renew_session(now, session));
    }

    /// A connection closed.
    pub(crate) fn closed(&self, conn: Conn) {
        self.state((), |state| state.closed(conn));
    }
}

#[cfg(test)]
impl Core {
    /// Stop State's clock at 0: a test then moves it, and nothing else does.
    /// Before the first request.
    pub(crate) fn freeze_for_test(&self) {
        self.clock.freeze();
    }

    /// The lease, which is also how long grace lasts from the start.
    pub(crate) fn lease_for_test(&self) -> u64 {
        crate::lease::lease_units()
    }

    /// Move the clock on to `second`, if it is not there yet, and look at the
    /// leases.
    pub(crate) fn run_to_for_test(&self, second: u64) {
        self.clock.run_to(second);
        self.tick();
    }

    /// Move the clock on by `seconds` without looking at anything.
    pub(crate) fn step_clock_for_test(&self, seconds: u64) {
        self.clock.step(seconds);
    }

    /// Drop `client`'s state, as its expiry does.
    pub(crate) fn forget_for_test(self: &Arc<Self>, client: ClientId) {
        self.drive(None, None, |state, now| state.forget_for_test(now, client));
    }

    /// Move State's clock on by `seconds` and look at the leases.
    pub(crate) fn advance_for_test(&self, seconds: u64) {
        self.clock.step(seconds);
        self.tick();
    }

    /// State itself, for what `test-util` reads and sets.
    #[allow(
        clippy::expect_used,
        reason = "a test of a fenced export does not read State"
    )]
    pub(crate) fn state_for_test<R>(&self, read: impl FnOnce(&mut State<Server>) -> R) -> R {
        read(&mut self.lock().expect("state is whole"))
    }
}

/// One call's [`state::Host`].
struct Run<'a, 'd, 'e> {
    core: &'a Core,
    disk: Option<&'d mut Disk<'e>>,
}

impl Run<'_, '_, '_> {
    fn work(&mut self, work: Work<Server>) -> Done<Server> {
        match work {
            Work::Confirm { .. } | Work::Record { .. } | Work::Expire { .. } => {
                let Some(records) = &self.core.records else {
                    return Done::Ok;
                };
                crate::seam::before_record();
                // A poisoned book may or may not match the disk.
                crate::sync::lock(records)
                    .map_or(Done::FlushFailed, |mut records| records.execute(work))
            }
            work => match self.disk.as_mut() {
                Some(disk) => disk(work),
                None => {
                    report(format_args!("a plan with no request to run it"));
                    Done::Err
                }
            },
        }
    }
}

impl Host<Server> for Run<'_, '_, '_> {
    fn locked(
        &mut self,
        call: impl FnOnce(&mut State<Server>, u64) -> Outcome<Server>,
    ) -> Outcome<Server> {
        let now = self.core.now();
        let Some(mut state) = self.core.lock() else {
            return Outcome::default();
        };
        let mut outcome = call(&mut state, now);
        for session in outcome.ended.drain(..) {
            self.core.backchannels.close(session);
        }
        drop(state);
        if let Some(table) = outcome.full.take() {
            self.core.refused_full(table);
        }
        outcome
    }

    fn execute(&mut self, work: Work<Server>) -> Done<Server> {
        self.work(work)
    }

    fn resume(&mut self, id: RequestId, turn: Turn<Server>) {
        let Ok(mut mail) = crate::sync::lock(&self.core.mail) else {
            return;
        };
        mail.insert(id, turn);
        drop(mail);
        self.core.arrived.notify_all();
    }

    fn close(&mut self, fd: Arc<Descriptor>) {
        drop(fd);
    }
}

/// The NFS number of a status State decided.
pub(crate) fn wire(status: state::Status) -> Status {
    use state::Status as S;
    match status {
        S::Ok => status::OK,
        S::NoEnt => status::NOENT,
        S::Exist => status::EXIST,
        S::ShareDenied => status::SHARE_DENIED,
        S::Denied => status::DENIED,
        S::Locked => status::LOCKED,
        S::LockRange => status::LOCK_RANGE,
        S::LocksHeld => status::LOCKS_HELD,
        S::OpenMode => status::OPENMODE,
        S::FileOpen => status::FILE_OPEN,
        S::Delay => status::DELAY,
        S::Io => status::IO,
        S::Perm => status::PERM,
        S::Inval => status::INVAL,
        S::NoSpace => status::NO_SPACE,
        S::Quota => status::DQUOT,
        S::ServerFault => status::SERVERFAULT,
        S::NoFileHandle => status::NO_FH,
        S::IsDir => status::ISDIR,
        S::NotDir => status::NOTDIR,
        S::Symlink => status::SYMLINK,
        S::WrongType => status::WRONG_TYPE,
        S::BadStateid => status::BAD_STATE,
        S::OldStateid => status::OLD_STATEID,
        S::Expired => status::EXPIRED,
        S::Grace => status::GRACE,
        S::NoGrace => status::NO_GRACE,
        S::ReclaimConflict => status::RECLAIM_CONFLICT,
        S::CompleteAlready => status::COMPLETE_ALREADY,
        S::StaleClientId => status::STALE_CLIENT,
        S::ClidInUse => status::CLID_INUSE,
        S::NotSame => status::NOT_SAME,
        S::WrongCred => status::WRONG_CRED,
        S::ClientIdBusy => status::CLIENTID_BUSY,
        S::BadSession => status::BAD_SESSION,
        S::BadSlot => status::BADSLOT,
        S::SeqMisordered => status::MISORDERED,
        S::SeqFalseRetry => status::FALSE_RETRY,
        S::RetryUncached => status::RETRY_UNCACHED_REP,
        S::NotOnlyOp => status::NOT_ONLY_OP,
        S::OpNotInSession => status::OP_NOT_IN_SESSION,
        S::ConnNotBound => status::CONN_NOT_BOUND_TO_SESSION,
        S::TooManyOps => status::TOO_MANY_OPS,
        S::ReqTooBig => status::REQ_TOO_BIG,
        S::RepTooBig => status::REP_TOO_BIG,
        S::RepTooBigToCache => status::REP_TOO_BIG_TO_CACHE,
        S::TooSmall => status::TOOSMALL,
    }
}
