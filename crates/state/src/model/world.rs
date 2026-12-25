//! The world, its actions, and how each one calls the real `step`.

use super::disk::{D0, D1, Disk, F0, F1, Fate, ROOT};
use super::judge::{Told, Track};
use super::owners;
use super::restart::{Given, Saved};
use super::server::{self, Cont, Conts, Event};
use super::wire::{Answer, Call, Header, M, Op, Res};
use crate::plan::{Entry, Owner};
use crate::reply::Status;
use crate::{
    Caller, ClientId, Conn, Done, Found, Key, Limits, Plan, Recovery, SessionId, State, User,
};
use glidenfs_kernels::io_check::File;
use glidenfs_kernels::{
    admission::Principal, courtesy::Standing, grace::Kind, session_replay::Phase,
    session_replay::identity,
};
use std::{
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};

macro_rules! witnesses {
    ($($name:ident = $text:literal,)*) => {
        #[derive(Clone, Copy, Debug)]
        pub enum Witness { $($name),* }
        impl Witness {
            pub fn name(self) -> &'static str {
                match self { $(Witness::$name => $text),* }
            }
            pub fn condition(self) -> fn(&Scenario, &World) -> bool {
                match self {
                    $(Witness::$name => |_, w| w.reached & (1 << Witness::$name as u32) != 0),*
                }
            }
        }
    };
}
witnesses! {
    Revoked = "reaches: state taken from a lapsed client",
    Courtesy = "reaches: courtesy client resumes",
    Lapsed = "reaches: stateless client expired",
    Undone = "reaches: undo",
    Shared = "reaches: an object not held reports a value of its bucket",
    Renamed = "reaches: rename succeeded",
    Removed = "reaches: remove succeeded",
    Truncated = "reaches: truncating open",
    Committed = "reaches: commit succeeded",
    Listed = "reaches: directory listed",
    RetryDelayed = "reaches: retry told to wait",
    Replayed = "reaches: cached reply replayed",
    Uncached = "reaches: uncached retry",
    FalseRetry = "reaches: false retry refused",
    TimedOut = "reaches: deadline",
    Withdrawn = "reaches: the reader withdraws a parked request",
    TooLate = "reaches: a withdrawal of a request that has moved since",
    Restarted = "reaches: second look differed",
    Fenced = "reaches: export fenced",
    Destroyed = "reaches: session destroyed",
    DestroyDelayed = "reaches: destroy told to wait",
    NotBound = "reaches: destroy from an unbound connection",
    Created = "reaches: session created",
    ClientGone = "reaches: client destroyed",
    Replaced = "reaches: reboot replaced the old client",
    ReplaceDelayed = "reaches: reboot waits for old requests",
    Shed = "reaches: record shed",
    NewClient = "reaches: a new client is taken",
    TableFull = "reaches: full table refused",
    Opened = "reaches: open granted",
    ShareDenied = "reaches: share conflict",
    Downgraded = "reaches: downgrade",
    Closed = "reaches: close",
    Locked = "reaches: lock granted",
    LockDenied = "reaches: lock conflict",
    Unlocked = "reaches: unlock",
    Freed = "reaches: stateid freed",
    Tested = "reaches: stateids tested",
    Expired = "reaches: EXPIRED",
    IoDenied = "reaches: anonymous I/O refused by a deny mode",
    Reclaimed = "reaches: reclaim",
    ReclaimConflict = "reaches: colliding reclaim",
    NoGrace = "reaches: reclaim refused",
    InGrace = "reaches: new state refused in grace",
    IoInGrace = "reaches: I/O under a reclaimed open in grace",
    GraceOver = "reaches: grace ends",
    CallbackRenewed = "reaches: a callback renews a lease",
    SlotRetired = "reaches: slot retired",
    RefusedRan = "reaches: a refused request runs when sent again",
    CallbackRefused = "reaches: callback offer refused",
    Reaped = "reaches: an unlinked object leaves the table",
    Made = "reaches: object created",
    Linked = "reaches: link",
    Set = "reaches: setattr",
    Unstable = "reaches: unstable write",
    Synced = "reaches: stable write",
    Exists = "reaches: name already there",
    Discarded = "reaches: private object removed",
    Looked = "reaches: lookup",
    Evicted = "reaches: a handle given up",
    Returned = "reaches: a changed object given up comes back",
    Held = "reaches: REMOVE or RENAME refused for an open",
    DirVictim = "reaches: a directory replaced by rename",
    Delayed = "reaches: DELAY",
    ReadBusy = "reaches: attributes read while a change runs",
    ReadStill = "reaches: attributes read at rest",
    LookRefused = "reaches: lookup refused the target",
    Refused = "reaches: a user refused",
    Allowance = "reaches: the owner against the mode",
    Written = "reaches: write succeeded",
    Crashed = "reaches: restart",
    RangeBound = "reaches: a lock state at its range bound",
    LockRange = "reaches: an unlock that would split past the bound",
    FileOpen = "reaches: a removal refused by a deny mode",
    Recalled = "reaches: slots recalled",
    RecallWaits = "reaches: a recall waits for a running slot",
    OpenFailed = "reaches: a first open that the disk fails",
    BadStateid = "reaches: a stateid refused",
    Reopened = "reaches: an object admitted by its handle",
    ReopenRaced = "reaches: a name gone before an object opened by handle is admitted",
    Resumed = "reaches: a start with the saved state",
    ImageRefused = "reaches: a saved state not loaded",
    ResumeRevoked = "reaches: an open revoked for a file that is gone",
    ResumeDropped = "reaches: a peer no longer admitted",
    Regranted = "reaches: a start under another grant",
}

/// One request a client sends.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub client: u8,
    /// Slot and sequence ID, or a request without SEQUENCE.
    pub slot: Option<(u32, u32)>,
    pub cache: bool,
    pub ops: &'static [Op],
    /// Calls that must be answered first, as a bit set.
    pub after: u8,
    /// Sent to the server after this many restarts.
    pub epoch: u8,
    /// The server refuses to run it when it is first sent.
    pub refused: bool,
    /// Who the AUTH_SYS credential names, in a scenario with real owners.
    pub user: Option<u8>,
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: &'static str,
    /// Clients that start with a session of two slots.
    pub clients: u8,
    /// They have sent RECLAIM_COMPLETE.
    pub complete: bool,
    /// The server keeps recovery records, and starts with these.
    pub recovery: Option<&'static [(u8, Kind)]>,
    /// The first client's session has a backchannel.
    pub backchannel: bool,
    /// Run to completion, through `drive`, before exploring.
    pub setup: Vec<Spec>,
    /// Objects State does not hold at the start: only their handles are out.
    pub cold: &'static [u8],
    pub calls: Vec<Spec>,
    pub errors: u8,
    pub crashes: u8,
    pub retries: u8,
    pub false_retries: u8,
    pub timeouts: u8,
    /// Calls the connection's reader runs without waiting, as a bit set. It
    /// withdraws one it finds parked, once.
    pub readers: u32,
    /// Times a client's connection may close.
    pub closes: u8,
    /// Time passing, one step per entry, each followed by the scan.
    pub ticks: &'static [u64],
    pub limits: Limits,
    /// The highest slot the server still grants.
    pub window: u32,
    /// Times a client answers on its backchannel.
    pub callbacks: u8,
    pub witnesses: &'static [Witness],
    /// Judge change values too, which keeps their history in the state.
    pub watch: bool,
    /// Clients all of whose requests for state are refused, as a bit set.
    pub unrecorded: u32,
    /// Clients that may be granted nothing at all.
    pub ungranted: u32,
    /// CB_RECALL_SLOTs the server may complete.
    pub recalls: u8,
    /// Clients whose every request for state after a loss is refused.
    pub refused_after_loss: u32,
    /// With real owners, the mode of `F0` and `F1` at the start; they belong
    /// to the owner and the group of `owners`.
    pub mode: Option<u32>,
    /// Clean stops.
    pub stops: u8,
    /// The grants a start may come with, each as a bit set of the clients it
    /// admits. Empty: every start admits every client.
    pub grants: &'static [u32],
}

/// The slots of a session; the last carries the setup's RECLAIM_COMPLETE.
pub(super) const SLOTS: u32 = 3;
/// The index bit of a client, and its client ID.
pub const fn client_id(index: u8) -> ClientId {
    ClientId(100 + index as u64)
}
pub const fn session_id(client: u8) -> SessionId {
    SessionId(200 + client as u128)
}
pub fn index_of(client: ClientId) -> u8 {
    (client.0.saturating_sub(100) % 32) as u8
}
pub fn bit(client: u8) -> u32 {
    1 << (client % 32)
}
pub fn principal(client: u8) -> Principal {
    Principal::Peer(u32::from(client))
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct World {
    pub state: State<M>,
    /// The COMPOUNDs the server is running.
    pub conts: Conts,
    pub disk: Disk,
    /// Whose records this server start loaded, in order.
    pub loaded: Vec<u8>,
    pub pending: Vec<(Plan<M>, Option<Done<M>>)>,
    pub calls: Vec<Track>,
    /// What the clients were told they hold.
    pub told: Vec<Told>,
    /// Newest version of each file a client saw a WRITE reply for.
    pub acked: BTreeMap<u8, u8>,
    /// Objects a client was given a handle of.
    pub seen: u32,
    /// What each change value of each object was reported with.
    pub observed: BTreeMap<(u8, u64), Content>,
    /// The values objects had when a change to a directory was issued.
    pub issued_from: std::collections::BTreeSet<u64>,
    /// Pins State let go of while a plan still read through them: the
    /// server's descriptors are reference counted.
    pub closing: Vec<u8>,
    /// A private name could not be removed.
    pub orphaned: bool,
    pub flush_failed: bool,
    /// This step delivered a failed write, so what waited for it may be told
    /// to try again.
    pub write_failed: bool,
    pub now: u64,
    pub epoch: u8,
    pub ticked: u8,
    pub errors: u8,
    pub crashes: u8,
    pub retries: u8,
    pub false_retries: u8,
    pub timeouts: u8,
    /// Calls of `readers` that parked, and those whose reader then acted.
    pub parked: u32,
    pub withdrawn: u32,
    pub closes: u8,
    pub callbacks: u8,
    pub recalls: u8,
    /// Clients whose slots were recalled.
    pub recalled: u32,
    /// Clients of `ungranted` that were granted something.
    pub granted: u32,
    /// Clients whose demotion the disk refused to write: their record still
    /// says what it did.
    pub undemoted: u32,
    /// When the last reclaim succeeded.
    pub reclaimed_at: Option<u64>,
    /// The co_ownerid and co_verifier of every client ID handed out.
    pub names: Vec<(ClientId, Vec<u8>, u64)>,
    /// Clients whose CREATE_SESSION was refused its callback offer.
    pub bad_offers: u32,
    pub broke: u64,
    pub reached: u128,
    /// What clean stops saved, oldest first; the launcher holds the token of
    /// the last.
    pub saved: Vec<Saved>,
    /// No server runs: the last one stopped cleanly.
    pub down: bool,
    pub stops: u8,
    /// The highest `other` seen in this boot's stateid table.
    pub top: u64,
    /// Sleepers resumed and not heard from since: client and the serial its
    /// CREATE_SESSION will carry.
    pub asleep: Vec<(u8, ClientId, u32)>,
    /// The clients the running server's grant admits.
    pub admits: u32,
    /// Clients some start did not admit: none of them may ever reclaim.
    pub barred: u32,
}

/// An object's bytes and listing.
pub type Content = (u8, Vec<(u8, u8)>);

/// How a false retry differs from the original.
#[allow(clippy::enum_variant_names, reason = "each names what is forged")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Forgery {
    OtherRequest,
    OtherUser,
    /// Only past the bytes a slot keeps, which the digest speaks for.
    OtherTail,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Issue(usize),
    /// The server makes a request's next call into State.
    Advance(Key),
    Execute(usize, Fate),
    Deliver(usize),
    Retry(usize),
    FalseRetry(usize, Forgery),
    Timeout(usize),
    Withdraw(usize),
    /// The connection of a client closes.
    Close(u8),
    /// A client answers a callback.
    Callback(u8),
    Tick,
    /// The client has seen the lowered window: recall its slots above 0.
    Recall(u8),
    /// Restart; `true` if the page cache reached the disk first.
    Crash(bool),
    /// A clean stop.
    Stop,
    /// A start given a saved file.
    Start(Given),
    /// The server is killed and started with a grant that admits these.
    Regrant(u32),
}

impl World {
    pub fn witness(&mut self, witness: Witness) {
        self.reached |= 1 << witness as u32;
    }

    pub fn lost(&self, client: u8) -> bool {
        self.disk.lost & bit(client) != 0
    }

    /// Whether what the client was told it holds is no longer its own: the
    /// loss is on disk, or the server revoked it (which `REVOKED_LIVE` and
    /// `LOST_UNRECORDED` judge).
    pub fn taken(&self, told: &Told) -> bool {
        self.lost(told.client)
            || matches!(
                self.state.states.get(told.id).map(|h| h.held.clone()),
                Some(crate::holding::Held::Revoked { .. })
            )
    }
}

impl Scenario {
    pub fn spec(&self, index: usize) -> Spec {
        let setup = self.setup.len();
        if index < setup {
            self.setup[index]
        } else {
            self.calls[index - setup]
        }
    }

    fn count(&self) -> usize {
        self.setup.len() + self.calls.len()
    }

    /// Which call an answer belongs to.
    pub fn index(&self, w: &World, answer: &Answer) -> Option<usize> {
        match answer.key {
            Key::Slot(session, slot) => (0..self.count()).find(|i| {
                let s = self.spec(*i);
                session_id(s.client) == session
                    && s.slot == Some((slot, answer.serial))
                    && s.epoch == w.epoch
            }),
            Key::Bare(conn) => (conn.0 >= 10).then(|| (conn.0 as usize - 10) % 20),
        }
    }

    /// Which call a running request is.
    pub fn index_of_cont(&self, w: &World, key: Key, cont: &server::Cont) -> Option<usize> {
        let answer = Answer {
            conn: cont.conn,
            key,
            serial: cont.serial,
            reply: super::wire::Reply::new(Status::Ok, Vec::new()),
            ran: false,
        };
        self.index(w, &answer)
    }

    /// Close what State or the server gave back. A data descriptor must not
    /// be in use; a pin stays open for the plan that reads through it.
    pub fn close(&self, w: &mut World, retired: &[u8]) {
        for fd in retired {
            let unrun = w.pending.iter().filter(|(_, done)| done.is_none());
            let uses: Vec<_> = unrun
                .map(|(plan, _)| super::effects::uses(&plan.work))
                .collect();
            let data = uses.iter().any(|(data, _)| data.contains(&Some(*fd)));
            if data {
                w.broke |= super::properties::FD_IN_USE;
            }
            // Kept open in the model either way, so that the plan still runs.
            if data || uses.iter().any(|(_, pins)| pins.contains(&Some(*fd))) {
                w.closing.push(*fd);
            } else if w.disk.fds.remove(fd).is_none() {
                w.broke |= super::properties::FD_MISUSE;
            }
        }
    }

    /// Call `index` as the client sends it: the first time on its own
    /// connection, a retry on a second one.
    pub fn call(&self, index: usize, retry: bool) -> Call {
        let spec = self.spec(index);
        let trunk: u64 = if retry { 20 } else { 0 };
        let (header, conn) = match spec.slot {
            Some((slot, serial)) => (
                Header::Sequence {
                    session: session_id(spec.client),
                    slot,
                    serial,
                    cache: spec.cache,
                },
                Conn(u64::from(spec.client) + trunk / 4),
            ),
            None => (Header::Bare, Conn(10 + trunk + index as u64)),
        };
        Call {
            conn,
            caller: Caller {
                principal: principal(spec.client),
                user: spec.user.map(owners::wire_user),
            },
            fresh: 110 + index as u64,
            header,
            identity: identity(&[index as u8], index as u128),
            ops: spec.ops.to_vec(),
            highest_granted: self.window,
            refuse_run: (spec.refused && !retry).then_some(Status::RepTooBig),
        }
    }

    /// Run a call to completion, as setup does: every plan succeeds at once.
    pub(super) fn run(&self, w: &mut World, call: Call) {
        let mut events = VecDeque::from([Event::Call(call)]);
        while let Some(event) = events.pop_front() {
            let out = server::step(&mut w.state, &mut w.conts, &mut w.disk, w.now, event);
            self.close(w, &out.retired);
            for answer in out.answers {
                if let Some(index) = self.index(w, &answer) {
                    self.judge(w, index, &answer.reply);
                }
            }
            for Plan { ticket, work } in out.plans {
                let done = self.setup_effect(w, ticket.0, work);
                events.push_back(Event::Finished(ticket, done));
            }
            events.extend(
                w.conts
                    .iter()
                    .filter(|(_, c)| c.ready())
                    .map(|(k, _)| Event::Advance(*k)),
            );
        }
    }

    /// The server as it starts: with the disk's records, and every client
    /// connected.
    pub(super) fn start(&self, w: &mut World) {
        let recovery = self.recovery.map(|_| self.recovery_of(w));
        w.loaded = recovery
            .iter()
            .flat_map(|r| r.records.iter().map(|r| r.owner[0]))
            .collect();
        w.state = State::new(self.limits, recovery, 1);
        self.admit_all(w);
        self.greet(w);
    }

    /// The disk's records under this start's grant, as the server reads them.
    fn recovery_of(&self, w: &mut World) -> Recovery {
        let found = w
            .disk
            .records
            .iter()
            .zip(0..)
            .filter_map(|(kind, client): (&Option<Kind>, u8)| {
                Some(Found {
                    owner: vec![client],
                    verifier: 1,
                    kind: (*kind)?,
                    principal: Some(principal(client)),
                })
            })
            .collect();
        let admits = w.admits;
        let records = &mut w.disk.records;
        // A record may be of a client no script drives: it has a bit too.
        let admitted =
            |who: &Principal| (0..32).any(|c| admits & bit(c) != 0 && *who == principal(c));
        let write = |kept: &[crate::Recovered]| {
            records.fill(None);
            for record in kept {
                records[usize::from(record.owner[0])] = Some(record.kind);
            }
            Ok::<_, core::convert::Infallible>(())
        };
        let deadline = w.now + self.limits.lease;
        match Recovery::under_grant(found, deadline, true, admitted, write) {
            Ok(recovery) => recovery,
            Err(never) => match never {},
        }
    }

    /// The server's root, and the objects a lookup has already found.
    pub(super) fn admit_all(&self, w: &mut World) {
        let who = principal(0);
        for object in [ROOT, D0, D1, F0, F1] {
            if object != ROOT && w.disk.links(object) == 0 || self.cold.contains(&object) {
                continue;
            }
            let entry = Entry {
                object,
                kind: w.disk.inodes[&object].kind,
                fd: w.disk.open(object),
            };
            let (result, outcome) = if object == ROOT {
                w.state.root(&who, entry)
            } else {
                let mut outcome = crate::Outcome::default();
                let result = w.state.admit_entry(&mut outcome, &who, entry);
                (result, outcome)
            };
            // A table too small for all of them holds what it can.
            let _full = result;
            self.close(w, &outcome.retired);
        }
    }

    /// Every client connects.
    fn greet(&self, w: &mut World) {
        w.names = (0..self.clients)
            .map(|client| (client_id(client), vec![client], 1))
            .collect();
        w.bad_offers = 0;
        for client in 0..self.clients {
            if w.admits & bit(client) == 0 {
                continue;
            }
            let exchange = Op::ExchangeId {
                owner: vec![client],
                verifier: 1,
                update: false,
                machine: None,
            };
            self.send(w, client, client_id(client).0, exchange);
            self.connect(w, client, client_id(client), 1);
            if self.complete {
                let call = Call {
                    conn: Conn(u64::from(client)),
                    caller: Caller {
                        principal: principal(client),
                        user: None,
                    },
                    fresh: 0,
                    header: Header::Sequence {
                        session: session_id(client),
                        slot: SLOTS - 1,
                        serial: 1,
                        cache: false,
                    },
                    identity: identity(&[], 0),
                    highest_granted: u32::MAX,
                    refuse_run: None,
                    ops: vec![Op::ReclaimComplete],
                };
                self.run(w, call);
            }
        }
    }

    fn disk(&self) -> Disk {
        let mut disk = Disk::new(self.recovery.unwrap_or_default());
        if let Some(mode) = self.mode {
            let file = File {
                uid: owners::OWNER_UID,
                gid: owners::GROUP,
                mode,
            };
            disk.attrs.extend([(F0, file), (F1, file)]);
        }
        disk
    }

    pub fn seed(&self) -> World {
        let mut w = World {
            state: State::new(self.limits, None, 1),
            conts: Conts::new(),
            disk: self.disk(),
            loaded: Vec::new(),
            pending: Vec::new(),
            calls: vec![Track::default(); self.count()],
            told: Vec::new(),
            acked: BTreeMap::new(),
            seen: 0,
            observed: BTreeMap::new(),
            issued_from: std::collections::BTreeSet::new(),
            closing: Vec::new(),
            orphaned: false,
            flush_failed: false,
            write_failed: false,
            now: 0,
            epoch: 0,
            ticked: 0,
            errors: self.errors,
            crashes: self.crashes,
            retries: self.retries,
            false_retries: self.false_retries,
            timeouts: self.timeouts,
            parked: 0,
            withdrawn: 0,
            closes: self.closes,
            callbacks: self.callbacks,
            recalls: self.recalls,
            recalled: 0,
            granted: 0,
            undemoted: 0,
            reclaimed_at: None,
            names: Vec::new(),
            bad_offers: 0,
            broke: 0,
            reached: 0,
            saved: Vec::new(),
            down: false,
            stops: self.stops,
            top: 0,
            asleep: Vec::new(),
            admits: u32::MAX,
            barred: 0,
        };
        self.start(&mut w);
        for index in 0..self.setup.len() {
            w.calls[index].issued = true;
            let call = self.call(index, false);
            self.run(&mut w, call);
            assert!(
                w.calls[index].answered.is_some(),
                "{}: setup stuck",
                self.name
            );
        }
        w.reached = 0;
        w
    }

    pub fn actions_of(&self, w: &World, actions: &mut Vec<Action>) {
        if w.down {
            return Self::starts(w, actions);
        }
        if w.stops > 0
            && w.pending.is_empty()
            && w.conts.is_empty()
            && w.state.image(w.now).is_some()
        {
            actions.push(Action::Stop);
        }
        // After a kill the file of an earlier stop may still be there.
        if w.crashes > 0 && !w.saved.is_empty() {
            Self::starts(w, actions);
        }
        for (at, (plan, done)) in w.pending.iter().enumerate() {
            match done {
                Some(_) => actions.push(Action::Deliver(at)),
                None => actions.extend(
                    Disk::fates(&plan.work, w.errors)
                        .into_iter()
                        .map(|fate| Action::Execute(at, fate)),
                ),
            }
        }
        actions.extend(
            w.conts
                .iter()
                .filter(|(_, c)| c.ready())
                .map(|(k, _)| Action::Advance(*k)),
        );
        for index in self.setup.len()..w.calls.len() {
            let track = &w.calls[index];
            let spec = self.spec(index);
            if w.admits & bit(spec.client) == 0 {
                continue;
            }
            let ready = spec.epoch == w.epoch
                && (0..self.calls.len())
                    .filter(|i| spec.after & (1 << i) != 0)
                    .all(|i| w.calls[self.setup.len() + i].answered.is_some());
            if !track.issued && ready {
                actions.push(Action::Issue(index));
            }
            if !track.issued || track.dead {
                continue;
            }
            if w.retries > 0 {
                actions.push(Action::Retry(index));
            }
            if w.false_retries > 0 && self.recorded(w, index) {
                actions.extend(
                    [
                        Forgery::OtherRequest,
                        Forgery::OtherUser,
                        Forgery::OtherTail,
                    ]
                    .map(|f| Action::FalseRetry(index, f)),
                );
            }
            if w.timeouts > 0 && track.answered.is_none() {
                actions.push(Action::Timeout(index));
            }
            if w.parked & !w.withdrawn & (1 << index) != 0 && track.answered.is_none() {
                actions.push(Action::Withdraw(index));
            }
        }
        if w.closes > 0 {
            actions.extend((0..self.clients).map(Action::Close));
        }
        if w.callbacks > 0 {
            actions.extend((0..self.clients).map(Action::Callback));
        }
        if w.recalls > 0 {
            actions.extend((0..self.clients).map(Action::Recall));
        }
        if usize::from(w.ticked) < self.ticks.len() {
            actions.push(Action::Tick);
        }
        if w.crashes > 0 {
            actions.extend([Action::Crash(false), Action::Crash(true)]);
            actions.extend(self.grants.iter().map(|&admits| Action::Regrant(admits)));
        }
    }

    /// The slot still records this call, finished or running.
    fn recorded(&self, w: &World, index: usize) -> bool {
        let spec = self.spec(index);
        let Some((slot, serial)) = spec.slot else {
            return false;
        };
        w.state
            .sessions
            .get(session_id(spec.client))
            .and_then(|s| s.slots.get(slot as usize))
            .is_some_and(|s| match s.phase {
                Phase::Running { serial: n } | Phase::Done { serial: n, .. } => n == serial,
                Phase::New | Phase::Retired => false,
            })
    }

    fn issue(&self, w: &mut World, index: usize) {
        w.calls[index].issued = true;
        self.wake(w, self.spec(index).client);
        if let Some(Op::PutFh { file }) = self.spec(index).ops.first() {
            w.calls[index].need = w.acked.get(file).copied().unwrap_or_default();
        }
        let call = self.call(index, false);
        self.step(w, Event::Call(call), None);
    }

    fn deliver(&self, w: &mut World, at: usize) -> Option<()> {
        let (plan, done) = w.pending.remove(at);
        let done = done?;
        if matches!(done, Done::FlushFailed) {
            w.flush_failed = true;
        }
        let key = match plan.ticket.0 {
            Owner::Request(id) => Some(id.key),
            _ => None,
        };
        let restarts = |w: &World| {
            key.and_then(|k| w.state.requests.get(k))
                .map_or(0, |r| r.restarts)
        };
        let was = restarts(w);
        // What the plan read through can close now.
        let closing = core::mem::take(&mut w.closing);
        self.close(w, &closing);
        let waiting = w.state.book.waiting();
        w.write_failed = matches!(done, Done::Err | Done::FlushFailed);
        self.step(w, Event::Finished(plan.ticket, done), None);
        w.write_failed = false;
        if restarts(w) > was {
            w.witness(Witness::Restarted);
        }
        if waiting && !w.state.book.waiting() {
            w.witness(Witness::GraceOver);
        }
        Some(())
    }

    fn retry(&self, w: &mut World, index: usize) {
        w.retries -= 1;
        let call = self.call(index, true);
        // One whose original was refused runs now, as new.
        let fresh = !self.recorded(w, index) && w.calls[index].answered.is_none();
        let answers = self.step(w, Event::Call(call), (!fresh).then_some(index));
        if !fresh
            && let Some(answer) = answers.first()
            && self.index(w, answer) == Some(index)
        {
            self.judge_retry(w, index, &answer.reply);
        }
    }

    fn forge(&self, w: &mut World, index: usize, forgery: Forgery) {
        w.false_retries -= 1;
        let mut call = self.call(index, true);
        match forgery {
            Forgery::OtherRequest => {
                call.identity = identity(&[index as u8 | 0x80], index as u128);
            }
            // Another user than the one who sent it.
            Forgery::OtherUser => {
                let other = match call.caller.user {
                    Some(user) if user == User::default() => owners::wire_user(owners::OWNER),
                    _ => User::default(),
                };
                call.caller.user = Some(other);
            }
            Forgery::OtherTail => {
                call.identity = identity(&[index as u8], !(index as u128));
            }
        }
        let answers = self.step(w, Event::Call(call), Some(index));
        match answers.first().map(|a| a.reply.sequence) {
            Some(Status::SeqFalseRetry) => w.witness(Witness::FalseRetry),
            Some(Status::Delay | Status::BadSession | Status::SeqMisordered) => {}
            _ => w.broke |= super::properties::FALSE_ACCEPTED,
        }
    }

    fn key_of(&self, index: usize) -> Key {
        let call = self.call(index, false);
        match call.header {
            Header::Sequence { session, slot, .. } => Key::Slot(session, slot),
            Header::Bare => Key::Bare(call.conn),
        }
    }

    /// A plan of the request in `key` is running.
    fn running(w: &World, key: Key) -> bool {
        w.pending
            .iter()
            .any(|(plan, _)| matches!(plan.ticket.0, Owner::Request(id) if id.key == key))
    }

    /// Which of the reader's requests State has parked: an operation is out
    /// and nothing of it runs.
    fn note_parked(&self, w: &mut World) {
        for index in self.setup.len()..w.calls.len() {
            let key = self.key_of(index);
            if self.readers & (1 << (index - self.setup.len())) != 0
                && w.calls[index].issued
                && w.conts.get(&key).is_some_and(|c| !c.ready())
                && !Self::running(w, key)
            {
                w.parked |= 1 << index;
            }
        }
    }

    /// The reader's `timeout` of a request it found parked, at any later
    /// moment: other requests run in between.
    fn withdraw(&self, w: &mut World, index: usize) {
        w.withdrawn |= 1 << index;
        let key = self.key_of(index);
        let running = Self::running(w, key);
        self.step(w, Event::Withdraw(key), None);
        if !w.conts.get(&key).is_some_and(Cont::untouched) {
            w.witness(Witness::TooLate);
            return;
        }
        w.witness(Witness::Withdrawn);
        let left = w
            .state
            .requests
            .get(key)
            .is_none_or(|r| r.op.is_some() || !r.holds.is_empty() || !r.queued.is_empty());
        if running || left || w.state.reserved.mentions(key) {
            w.broke |= super::properties::WITHDRAWN;
        }
    }

    fn time_out(&self, w: &mut World, index: usize) {
        w.timeouts -= 1;
        let key = self.key_of(index);
        let results = |w: &World| w.conts.get(&key).map_or(0, |c| c.results.len());
        let before = results(w);
        self.step(w, Event::Timeout(key), None);
        let delayed = w
            .conts
            .get(&key)
            .is_some_and(|c| c.results.last() == Some(&Res::Failed(Status::Delay)));
        if delayed && results(w) > before {
            w.witness(Witness::TimedOut);
        }
    }

    /// §8.3: a callback reply renews the lease, unless it already ran out.
    fn callback(&self, w: &mut World, client: u8) {
        w.callbacks -= 1;
        let renewed = |w: &World| {
            let c = w.state.clients.get(client_id(client));
            c.map(|c| (c.renewed, w.state.lapsed(c, w.now)))
        };
        let before = renewed(w);
        w.state.renew_session(w.now, session_id(client));
        match (before, renewed(w)) {
            (Some((then, lapsed)), Some((now, _))) if then != now => {
                if lapsed {
                    w.broke |= super::properties::REVIVED;
                } else {
                    w.witness(Witness::CallbackRenewed);
                }
            }
            _ => {}
        }
    }

    /// §20.8: the slots above 0 are given back, unless one of them runs.
    fn recall(&self, w: &mut World, client: u8) {
        w.recalls -= 1;
        let session = session_id(client);
        let slots = |w: &World| w.state.sessions.get(session).map_or(0, |s| s.slots.len());
        let before = slots(w);
        let (idle, _replies) = w.state.recall_slots(session, 0, true);
        if !idle {
            w.witness(Witness::RecallWaits);
        } else if slots(w) < before {
            w.recalled |= bit(client);
            w.witness(Witness::Recalled);
        }
    }

    pub fn transition(&self, last: &World, action: Action) -> Option<World> {
        let mut w = last.clone();
        let courtesy: Vec<ClientId> = w
            .state
            .clients
            .iter()
            .filter(|(_, c)| matches!(c.standing, Standing::Courtesy { .. }))
            .map(|(id, _)| id)
            .collect();
        match action.clone() {
            Action::Issue(index) => self.issue(&mut w, index),
            Action::Advance(key) => {
                self.step(&mut w, Event::Advance(key), None);
            }
            Action::Execute(at, fate) => self.execute(&mut w, at, fate),
            Action::Deliver(at) => self.deliver(&mut w, at)?,
            Action::Retry(index) => self.retry(&mut w, index),
            Action::FalseRetry(index, forgery) => self.forge(&mut w, index, forgery),
            Action::Timeout(index) => self.time_out(&mut w, index),
            Action::Withdraw(index) => self.withdraw(&mut w, index),
            Action::Close(client) => {
                w.closes -= 1;
                self.step(&mut w, Event::Closed(Conn(u64::from(client))), None);
            }
            Action::Callback(client) => self.callback(&mut w, client),
            Action::Tick => {
                w.now += self.ticks[usize::from(w.ticked)];
                w.ticked += 1;
                self.step(&mut w, Event::Tick, None);
            }
            Action::Recall(client) => self.recall(&mut w, client),
            Action::Crash(cache) => self.crash(&mut w, cache),
            Action::Stop => self.stop(&mut w),
            Action::Start(given) => self.start_given(&mut w, given),
            Action::Regrant(admits) => self.regrant(&mut w, admits),
        }
        let new = w.state.states.iter().map(|(id, _)| id);
        let new: Vec<u64> = new
            .filter(|id| last.state.states.get(*id).is_none())
            .collect();
        // §8.2.4: an `other` is given out once in a boot.
        if !matches!(
            action,
            Action::Crash(_) | Action::Start(_) | Action::Regrant(_)
        ) && new.iter().any(|id| *id <= w.top)
        {
            w.broke |= super::properties::REUSED_OTHER;
        }
        w.top = w
            .state
            .states
            .iter()
            .map(|(id, _)| id)
            .max()
            .unwrap_or(0)
            .max(w.top);
        for client in courtesy {
            let resumed = w
                .state
                .clients
                .get(client)
                .is_some_and(|c| c.standing == Standing::Active);
            if resumed {
                w.witness(Witness::Courtesy);
            }
        }
        self.note_parked(&mut w);
        self.observe(&mut w);
        w.disk.normalize();
        w.state.canonical_use();
        if w.conts
            .values()
            .all(|c| c.looked.is_none() && c.opened.is_none())
        {
            w.state.canonical_tokens();
        }
        if !self.watch {
            w.state.canonical_values();
        }
        Some(w)
    }
}
