//! The server's side of ownership for one export: the kernel's table
//! (`ownership::server`) behind one lock with no I/O under it, what is durable
//! of it, the connections of the owners, and what each plain request is
//! touching.
//!
//! Lock order: `gate`, then an owner's log (a value of `applying`), then the
//! map `applying`, then `store`, then `table`. `gate`, `store` and `table` are
//! not held across a call into `core`, the disk or a connection; an owner's
//! log is held for a whole change. So the map is held only to take a log out
//! or to remove one, never while a log is waited for, and no thread holds two
//! logs.
//!
//! Where the kernel answers `Flush`, the files the owner wrote are written
//! out, then its mark moved and synced, then the kernel told ([`touched`]);
//! either failing ends the owner.
//!
//! Under a grant no permission is asked, so a folder is lent only on an export
//! whose policy leaves every claimed id as it is ([`identity::lends`]). On any
//! other GRANT refuses, and grants an earlier instance left end when the table
//! is loaded: their holders lose what they had not sent.
//!
//! APPLY runs one owner's changes one at a time, in position order, each
//! between the kernel's `Change` and `Finished`.
//!
//! The server moves an owner's mark once per batch of name changes
//! (`redo::batch_end`), before the first change that does not fit. After a
//! restart the owner sends its name changes first (NAMES), and each change is
//! then decided by `redo::step` against the mark. **This rests on ext4 keeping
//! the order of metadata operations**: what survives a crash is every change up
//! to the mark and some first ones of the batch after it, the mark's attribute
//! included, since it is on the same file system as the export.
//!
//! The program is off unless the server is started with `--owners`.
mod adopt;
pub(crate) mod applied;
mod apply;
mod calls;
mod ends;
pub(crate) mod held;
pub(crate) mod index;
mod kept;
mod listing;
mod looks;
pub(crate) mod parents;
pub(crate) mod push;
mod refusal;
pub(crate) mod replay;
mod room;
pub(crate) mod rpc;
mod store;
pub(crate) mod touched;

use index::Indexes;
use kept::Kept;
use looks::{Looks, View};
use parents::{Parents, Reached};
pub(crate) use push::{Pusher, StreamPusher};
use touched::Touched;

use crate::{
    core::{Core, ObjectId},
    report::{Counter, report},
    status::{DELAY, IO, SERVERFAULT},
    sync::lock,
    volume::{DurableDirectory, Walk},
    xdr::Result,
};
use glidenfs_kernels::{
    identity::{self, Policy},
    ownership::{
        GrantId, KEPT_MOST, Millis, Node, OwnerId, Position, Principal,
        expiry::holder_over,
        room::{Disk, Promise, left_of, promised},
        server::{self, Event, Out, Reply, Server},
    },
    turns::Turns,
};
use glidenfs_state::ClientId;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io,
    sync::{
        Arc, Mutex, RwLock, RwLockReadGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// How often a recall that was not answered is sent again.
const RESEND: Duration = Duration::from_secs(1);

/// The most owners of one sandbox remembered as sleeping: one more and the
/// longest remembered is taken as awake.
const SLEEPERS: usize = 8;

/// An owner that said HELLO.
struct Peer {
    client: ClientId,
    principal: Principal,
    /// The connection its calls must come on.
    conn: u64,
    boot: u64,
    /// Where its log ended when it last said HELLO.
    end: u64,
    pusher: Arc<dyn Pusher>,
}

pub(crate) struct Table {
    pub(crate) server: Server,
    /// Counts the changes of what must be on disk.
    generation: u64,
    peers: HashMap<OwnerId, Peer>,
    /// Owners whose log a step removed and of which something may be left.
    gone: Vec<OwnerId>,
    /// The NFS client of each owner that holds something or is connected, so
    /// that State is told when it holds nothing any more.
    pub(crate) clients: HashMap<OwnerId, ClientId>,
    /// When each owner last called.
    heard: HashMap<OwnerId, Millis>,
    /// The META walk of each live grant that has one.
    walks: HashMap<u64, Walking>,
    /// Owners ended for another reason than their own release.
    ended: Counter,
    /// APPLYs answered with an error.
    refused: Counter,
    /// GRANTs refused, by [`Reason`](server::Reason).
    grant_refused: [Counter; refusal::REASONS],
    /// Changes the machine could not run yet: told to run again.
    postponed: Counter,
    /// The change of each owner that the machine could not run yet, and why.
    stuck: HashMap<OwnerId, (Position, u32)>,
    /// Owners found keeping what somebody waited for.
    overdue: Counter,
    /// A kept file may have no owner and no open left.
    unswept: bool,
    /// The chains plain requests are running on: no grant is made over them.
    running: BTreeMap<u64, Claim>,
    next_running: u64,
    /// Counts the requests that moved or removed something and have ended, so
    /// that a chain read before one of them is not granted.
    moved: u64,
    recalled: HashMap<u64, Instant>,
    /// Owners whose PROCEED was not sent: their connection took no data.
    owed: HashSet<OwnerId>,
    /// What each owner wrote that no sync covers yet.
    touched: HashMap<OwnerId, Touched>,
    kept: Kept,
    pub(crate) indexes: Indexes,
    /// What the kernel asked to have made durable and nobody has taken yet.
    flushes: Vec<(OwnerId, Position)>,
    /// Owners whose log an earlier instance left and of which nothing has
    /// been applied since: they send their names first.
    unreplayed: HashSet<OwnerId>,
    /// Who may hold a partial NAMES.
    held: Turns,
    /// The partial NAMES, each of an owner `held` gave a slot. Here and not
    /// with the owner's log, so that dropping one waits for nobody.
    pub(crate) partial: HashMap<OwnerId, replay::Names>,
    /// The owners each sandbox announced a sleep of, the latest last.
    sleepers: HashMap<Principal, Vec<OwnerId>>,
}

impl Table {
    /// Remembers what an admitted request reaches, until `pass` is dropped:
    /// what it changes, what it takes a name of, the folders it moves, and
    /// where it takes a name.
    fn remember(
        &mut self,
        pass: &mut Running<'_>,
        touched: &[Node],
        unnamed: &[Node],
        moved: &[Node],
        taking: &[Node],
    ) {
        let touched = touched.iter().map(|n| (n, false, false, false));
        let unnamed = unnamed.iter().map(|n| (n, false, true, false));
        let moved = moved.iter().map(|n| (n, true, true, false));
        let taking = taking.iter().map(|n| (n, false, false, true));
        let claims = touched.chain(unnamed).chain(moved).chain(taking);
        for (node, folder, renames, takes) in claims {
            let id = self.next_running;
            self.next_running += 1;
            let claim = Claim {
                node: node.clone(),
                moves: server::moves_below(folder),
                renames,
                read_at: pass.read_at,
                takes,
            };
            self.running.insert(id, claim);
            pass.ids.push(id);
        }
    }

    /// The owners that hold a grant, each with its client. Not `peers`: an
    /// owner whose connection closed keeps its grants, and is over once its
    /// client's lease is.
    fn holders(&self) -> Vec<(OwnerId, ClientId, Millis)> {
        self.clients
            .iter()
            .filter(|(owner, _)| self.server.grants.iter().any(|g| g.owner == **owner))
            .map(|(owner, client)| {
                let heard = self.heard.get(owner).copied().unwrap_or(Millis(0));
                (*owner, *client, heard)
            })
            .collect()
    }
}

/// A walk, or the call that has it.
enum Walking {
    Here(Walk),
    Out,
}

/// One export's ownership.
pub(crate) struct Ownership {
    pub(crate) table: Mutex<Table>,
    looks: Looks,
    store: Mutex<store::Store>,
    /// Plain requests hold it while no owner has come, so that the first HELLO
    /// can wait for those that did not say what they touch.
    gate: RwLock<()>,
    watched: AtomicBool,
    /// Whether the export's policy lets a folder be lent.
    lends: bool,
    /// The most deleted files kept for one owner.
    pub(crate) kept_most: u64,
    /// What is kept for the grants, for plain requests to read without the
    /// table.
    kept_blocks: AtomicU64,
    kept_inodes: AtomicU64,
    pub(crate) parents: Parents,
    /// A file with no known folder has been asked about.
    index_wanted: AtomicBool,
    pub(crate) reached: Reached,
    /// One lock per owner, taken through [`Self::log_of`].
    pub(crate) applying: Mutex<HashMap<OwnerId, Arc<Mutex<applied::Made>>>>,
    /// The export's file system.
    filesystem: File,
    origin: Instant,
    /// Time a test has made pass.
    #[cfg(test)]
    skipped: AtomicU64,
}

/// [`KEPT_MOST`], unless a test gives a fixture server fewer.
fn kept_most() -> u64 {
    #[cfg(any(test, feature = "fixture"))]
    if let Some(most) = std::env::var("GLIDENFS_FIXTURE_KEPT")
        .ok()
        .and_then(|most| most.parse().ok())
    {
        return most;
    }
    KEPT_MOST
}

/// What one running request has its hands on.
struct Claim {
    node: Node,
    /// It moves or removes what is there: no grant at, above or below.
    moves: bool,
    /// It takes a name away: chains read before it ends are stale.
    renames: bool,
    /// What had been forgotten when `node` was about to be read.
    read_at: u64,
    /// A name is being taken in the folder `node`: nothing below it is lent.
    takes: bool,
}

/// What a plain request is about to reach.
pub(crate) struct Reach {
    /// Names and objects it reads or changes.
    pub(crate) touched: Vec<Node>,
    /// Folders it moves or removes, and all below them.
    pub(crate) moved: Vec<Node>,
    /// Anything else it moves or removes, of which only the name goes.
    pub(crate) unnamed: Vec<Node>,
    /// The folders in which it takes a name.
    pub(crate) taking: Vec<Node>,
    /// [`Ownership::moves_ended`] from before any of it was read.
    pub(crate) seen: u64,
    /// The inodes of what has an empty chain among the above.
    pub(crate) lost: Vec<u64>,
}

/// What a plain request holds while it runs.
pub(crate) enum Pass<'a> {
    /// No owner yet: the request is waited for at the first HELLO.
    Unwatched(#[allow(dead_code, reason = "held until dropped")] RwLockReadGuard<'a, ()>),
    Watched(Running<'a>),
}

/// The entry of a request in the running table.
pub(crate) struct Running<'a> {
    owners: &'a Ownership,
    ids: Vec<u64>,
    /// Those noted on the copy of the grants, not in the table.
    noted: Vec<u64>,
    /// The parents' stamp before this request's chains were read. Until it is
    /// said, any: what such a request touches counts as anywhere.
    pub(crate) read_at: u64,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.owners.looks.drop_noted(&self.noted);
        if !self.ids.is_empty()
            && let Ok(mut table) = lock(&self.owners.table)
        {
            for id in &self.ids {
                if table.running.remove(id).is_some_and(|claim| claim.renames) {
                    table.moved += 1;
                }
            }
        }
    }
}

/// The part of the table that is durable, to tell whether a step changed it.
/// Grant numbers only rise, so a count and the last number see every change of
/// the grants. How far a log is durable is not here: the owner's mark holds it,
/// on disk before the step that says so, and a sync writes no table.
#[derive(PartialEq, Eq)]
struct Durable {
    last: u64,
    floor: u64,
    grants: usize,
    logs: Vec<(u128, u64, u64, bool, bool)>,
}

fn durable(server: &Server) -> Durable {
    Durable {
        last: server.last.0,
        floor: server.floor.0,
        grants: server.grants.len(),
        logs: server
            .logs
            .iter()
            .map(|log| {
                (
                    log.owner.0,
                    log.principal.0,
                    log.boot.0,
                    log.failed.is_some(),
                    log.unsaved,
                )
            })
            .collect(),
    }
}

impl Table {
    /// The grants `owner` holds.
    fn held(&self, owner: OwnerId) -> Vec<glidenfs_wire::owner::GrantId> {
        self.server
            .grants
            .iter()
            .filter(|grant| grant.owner == owner)
            .map(|grant| glidenfs_wire::owner::GrantId(grant.number.0))
            .collect()
    }

    fn step(&mut self, event: Event, now: Millis) -> Out {
        let before = durable(&self.server);
        let asked_for = matches!(event, Event::Release { .. });
        let (held, cause) = (refusal::held(&self.server), refusal::cause(&event));
        let logs: Vec<OwnerId> = self.server.logs.iter().map(|log| log.owner).collect();
        let fenced: Vec<OwnerId> = self.fenced().collect();
        let (server, out) = server::step(std::mem::take(&mut self.server), event, now);
        self.server = server;
        self.report_overdue(&fenced);
        let left = &self.server.logs;
        self.gone.extend(
            logs.into_iter()
                .filter(|owner| !left.iter().any(|log| log.owner == *owner)),
        );
        if self.server.grants.len() < before.grants {
            self.unswept = true;
        }
        if !asked_for && self.server.grants.len() < before.grants {
            refusal::report_ends(&self.ended, &held, &self.server, cause);
        }
        if before != durable(&self.server) {
            self.generation += 1;
        }
        if let Reply::Flush { owner, upto } = out.reply {
            self.flushes.push((owner, upto));
        }
        out
    }
}

impl Table {
    /// A call to `owner` was dropped: it is sent again by a later step, at the
    /// latest the next second's.
    fn not_sent(&mut self, owner: OwnerId, call: push::Call) {
        match call {
            push::Call::Proceed => {
                self.owed.insert(owner);
            }
            push::Call::Recall(grant) => {
                self.recalled.remove(&grant);
            }
        }
    }

    /// The owners that are overdue.
    fn fenced(&self) -> impl Iterator<Item = OwnerId> {
        let logs = self.server.logs.iter();
        logs.filter(|log| log.fenced.is_some()).map(|log| log.owner)
    }

    /// Say which owners a step found overdue: those that were not `before`.
    fn report_overdue(&self, before: &[OwnerId]) {
        for owner in self.fenced().filter(|owner| !before.contains(owner)) {
            let folder = self
                .server
                .grants
                .iter()
                .find(|g| g.owner == owner && self.server.recalled.contains(&g.number))
                .and_then(|g| g.node.last().copied())
                .unwrap_or_default();
            self.overdue.bump(
                "owners_overdue",
                &"an owner kept a folder somebody waited for",
            );
            let why = match self.stuck.get(&owner) {
                Some((at, errno)) => format!(
                    "the server could not run its change {}, errno {errno}: that one and all after it are lost",
                    at.0
                ),
                None => "what it has not sent is lost".to_owned(),
            };
            report(format_args!(
                "owner {:032x} overdue: folder {} not given back in time; it is not renewed and is ended; {why}",
                owner.0, folder.0
            ));
        }
    }

    /// The owner that `client` is, connected or not: a closed connection does
    /// not make the holder's own requests a stranger's. The connected one
    /// first, should a client have said HELLO as two.
    fn owner_of(&self, client: ClientId) -> Option<OwnerId> {
        let mut peers = self.peers.iter();
        let connected = peers.find(|(_, peer)| peer.client == client);
        connected.map(|(owner, _)| *owner).or_else(|| {
            let mut clients = self.clients.iter();
            clients
                .find(|(_, of)| **of == client)
                .map(|(owner, _)| *owner)
        })
    }
}

/// What a step left to do once the table is unlocked.
#[derive(Default)]
struct Effects {
    generation: u64,
    /// Owners to tell to ask again, and recalls to send.
    pushes: Vec<(OwnerId, Arc<dyn Pusher>, push::Call)>,
    /// Owners of which nothing may be left behind.
    gone: Vec<OwnerId>,
    /// Whether each owner's client holds a grant now.
    holds: Vec<(ClientId, bool)>,
    /// The owners that hold a grant: no other has reached anything.
    granted: Vec<OwnerId>,
    /// What is kept for the grants.
    kept: Disk,
    flushes: Vec<(OwnerId, Position)>,
}

impl Ownership {
    /// The table the last instance left in `directory`, in grace.
    pub(crate) fn load(
        directory: DurableDirectory,
        filesystem: File,
        lease: Millis,
        policy: &Policy,
    ) -> io::Result<Self> {
        let lends = identity::lends(policy);
        let mut store = store::Store::new(directory);
        store.provision()?;
        let (server, watched) = store.load(lease, lends)?;
        // A stop between a log's end and its mark's removal left the file.
        for owner in store.marked_owners()? {
            if !server.logs.iter().any(|log| log.owner == owner) {
                store.remove_mark(owner)?;
            }
        }
        let kept_room = promised(&server.grants, &server.rooms, None);
        let unreplayed = server.logs.iter().map(|log| log.owner).collect();
        let table = Table {
            server,
            generation: 0,
            peers: HashMap::new(),
            clients: HashMap::new(),
            gone: Vec::new(),
            heard: HashMap::new(),
            walks: HashMap::new(),
            ended: Counter::new(),
            refused: Counter::new(),
            grant_refused: std::array::from_fn(|_| Counter::new()),
            postponed: Counter::new(),
            stuck: HashMap::new(),
            overdue: Counter::new(),
            // An earlier instance may have left kept files.
            unswept: true,
            running: BTreeMap::new(),
            next_running: 0,
            moved: 0,
            recalled: HashMap::new(),
            owed: HashSet::new(),
            touched: HashMap::new(),
            kept: Kept::default(),
            indexes: Indexes::default(),
            flushes: Vec::new(),
            unreplayed,
            held: Turns::new(held::NAMES_HELD),
            partial: HashMap::new(),
            sleepers: HashMap::new(),
        };
        Ok(Self {
            looks: Looks::new(View::of(&table)),
            table: Mutex::new(table),
            store: Mutex::new(store),
            gate: RwLock::new(()),
            watched: AtomicBool::new(watched),
            lends,
            kept_most: kept_most(),
            kept_blocks: AtomicU64::new(kept_room.blocks),
            kept_inodes: AtomicU64::new(kept_room.inodes),
            parents: Parents::default(),
            index_wanted: AtomicBool::new(false),
            reached: Reached::default(),
            applying: Mutex::default(),
            filesystem,
            origin: Instant::now(),
            #[cfg(test)]
            skipped: AtomicU64::new(0),
        })
    }

    fn now(&self) -> Millis {
        let now = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        #[cfg(test)]
        let now = now.saturating_add(self.skipped.load(Ordering::Acquire));
        Millis(now)
    }

    /// As if `time` had passed for this table. State's clock stands.
    #[cfg(test)]
    pub(crate) fn pass_for_test(&self, time: Millis) {
        self.skipped.fetch_add(time.0, Ordering::AcqRel);
    }

    /// The log of `owner`, for a test to hold as a long change does.
    #[cfg(test)]
    pub(crate) fn log_for_test(&self, owner: OwnerId) -> Result<Arc<Mutex<applied::Made>>> {
        Ok(Arc::clone(lock(&self.applying)?.entry(owner).or_default()))
    }

    /// Whether somebody has come for `log`, which the caller holds: it has
    /// taken it out of the map, or waits for it with the map in hand.
    #[cfg(test)]
    pub(crate) fn log_waited_for_for_test(&self, log: &Arc<Mutex<applied::Made>>) -> bool {
        Arc::strong_count(log) > 2 || self.applying.try_lock().is_err()
    }

    #[cfg(test)]
    pub(crate) fn peers_for_test(&self) -> Result<usize> {
        Ok(lock(&self.table)?.peers.len())
    }

    /// The last table written, to tell whether a call wrote one.
    #[cfg(test)]
    pub(crate) fn table_written(&self) -> u64 {
        self.store.lock().map_or(0, |store| store.written())
    }

    pub(crate) fn watched(&self) -> bool {
        self.watched.load(Ordering::Acquire)
    }

    /// Before a plain request looks at what it touches.
    pub(crate) fn enter(&self) -> Result<Pass<'_>> {
        let guard = self.gate.read().map_err(|e| {
            crate::sync::poisoned(&e);
            SERVERFAULT
        })?;
        if self.watched() {
            return Ok(Pass::Watched(Running {
                owners: self,
                ids: Vec::new(),
                noted: Vec::new(),
                read_at: u64::MAX,
            }));
        }
        Ok(Pass::Unwatched(guard))
    }

    /// Say from now on what every plain request touches, and wait for the ones
    /// that did not.
    fn watch(&self) -> Result<()> {
        if !self.watched.swap(true, Ordering::AcqRel) {
            drop(self.gate.write().map_err(|e| {
                crate::sync::poisoned(&e);
                SERVERFAULT
            })?);
        }
        Ok(())
    }

    /// The owner that `client` is, or the name a plain client waits under: an
    /// owner's id never has a zero upper half (`rpc` refuses one).
    fn who(table: &Table, client: ClientId) -> OwnerId {
        table
            .owner_of(client)
            .unwrap_or(OwnerId(u128::from(client.0)))
    }

    /// What is left to do after steps that may have changed the grants and
    /// told `proceed` to ask again.
    fn effects(table: &mut Table, proceed: &[OwnerId], recall: bool) -> Effects {
        let mut effects = Effects {
            generation: table.generation,
            flushes: std::mem::take(&mut table.flushes),
            ..Effects::default()
        };
        for owner in proceed {
            if let Some(peer) = table.peers.get(owner) {
                effects
                    .pushes
                    .push((*owner, Arc::clone(&peer.pusher), push::Call::Proceed));
            }
        }
        if recall {
            // Owed to an owner that is away, too, while the table knows it.
            let (peers, server) = (&table.peers, &table.server);
            table.owed.retain(|owner| {
                let Some(peer) = peers.get(owner) else {
                    return server.logs.iter().any(|log| log.owner == *owner);
                };
                effects
                    .pushes
                    .push((*owner, Arc::clone(&peer.pusher), push::Call::Proceed));
                false
            });
            let now = Instant::now();
            for grant in &table.server.grants {
                let due = table.server.recalled.contains(&grant.number)
                    && table
                        .recalled
                        .get(&grant.number.0)
                        .is_none_or(|sent| now.duration_since(*sent) >= RESEND);
                if due && let Some(peer) = table.peers.get(&grant.owner) {
                    table.recalled.insert(grant.number.0, now);
                    effects.pushes.push((
                        grant.owner,
                        Arc::clone(&peer.pusher),
                        push::Call::Recall(grant.number.0),
                    ));
                }
            }
        }
        let server = &table.server;
        let holding = |owner: &OwnerId| server.grants.iter().any(|g| g.owner == *owner);
        effects.holds = table
            .clients
            .iter()
            .map(|(owner, client)| (*client, holding(owner)))
            .collect();
        effects.granted = server.grants.iter().map(|g| g.owner).collect();
        effects.kept = promised(&server.grants, &server.rooms, None);
        effects.gone = std::mem::take(&mut table.gone);
        table
            .unreplayed
            .retain(|owner| server.logs.iter().any(|log| log.owner == *owner));
        let peers = &table.peers;
        table
            .clients
            .retain(|owner, _| peers.contains_key(owner) || holding(owner));
        table.heard.retain(|owner, _| {
            peers.contains_key(owner) || server.logs.iter().any(|l| l.owner == *owner)
        });
        table
            .touched
            .retain(|owner, _| server.logs.iter().any(|l| l.owner == *owner));
        table
            .held
            .retain(|owner| server.logs.iter().any(|l| l.owner == *owner));
        table
            .stuck
            .retain(|owner, _| server.logs.iter().any(|l| l.owner == *owner));
        table
            .walks
            .retain(|number, _| server.grants.iter().any(|g| g.number.0 == *number));
        table.kept.retain(&server.grants);
        table.indexes.retain(&server.grants);
        effects
    }

    /// Make what a step decided true: on disk before anyone is told. The
    /// answers of the steps that the flushes led to come back, per owner.
    fn apply(&self, core: &Core, mut effects: Effects) -> Result<Vec<(OwnerId, Reply)>> {
        let mut answers = Vec::new();
        self.set_promise(effects.kept);
        loop {
            if let Err(status) = self.persist(effects.generation) {
                // Not dropped: the kernel waits for each of them.
                let mut table = lock(&self.table)?;
                table.flushes.append(&mut effects.flushes);
                table.gone.append(&mut effects.gone);
                return Err(status);
            }
            // After the table that no longer has their logs is on disk.
            for owner in effects.gone.drain(..) {
                if let Err(status) = self.forget(owner) {
                    // The next start removes the mark that was left.
                    report(format_args!("an ended owner not forgotten: {}", status.0));
                }
            }
            self.reached.retain(&effects.granted);
            for (client, holds) in effects.holds.drain(..) {
                core.set_owner(client, holds);
            }
            for (owner, pusher, call) in effects.pushes.drain(..) {
                if !pusher.push(&call) {
                    lock(&self.table)?.not_sent(owner, call);
                }
            }
            let Some((owner, upto)) = effects.flushes.pop() else {
                self.publish()?;
                return Ok(answers);
            };
            let event = match self.make_durable(owner, upto) {
                Ok(()) => Event::SyncDone { owner, upto },
                Err(e) => {
                    report(format_args!("an owner's changes not written out: {e}"));
                    Event::SyncFailed { owner }
                }
            };
            let now = self.now();
            let mut rest = std::mem::take(&mut effects.flushes);
            let mut table = lock(&self.table)?;
            let out = table.step(event, now);
            answers.push((owner, out.reply));
            effects = Self::effects(&mut table, &out.proceed, true);
            effects.flushes.append(&mut rest);
            self.set_promise(effects.kept);
        }
    }

    /// An owner whose log has gone leaves nothing of it behind: no ids it
    /// made, no repeat under way, no mark. One that comes again starts as any
    /// new owner.
    fn forget(&self, owner: OwnerId) -> Result<()> {
        lock(&self.applying)?.remove(&owner);
        self.reached.drop_owner(owner);
        let store = lock(&self.store)?;
        // Checked under the store's lock: a new grant makes its file after.
        let back = {
            let mut table = lock(&self.table)?;
            table.partial.remove(&owner);
            table.server.logs.iter().any(|log| log.owner == owner)
        };
        if !back {
            store.remove_mark(owner).map_err(|e| {
                report(format_args!("an owner's mark not removed: {e}"));
                SERVERFAULT
            })?;
        }
        Ok(())
    }

    /// Make what the server has applied for `owner` durable up to `upto`:
    /// write out what it wrote, then move its mark. A file is forgotten only
    /// once the mark that covers it is on disk.
    fn make_durable(&self, owner: OwnerId, upto: Position) -> io::Result<()> {
        touched::write_out(&self.touched_by(owner)?)?;
        {
            let store =
                lock(&self.store).map_err(|_status| io::Error::other("ownership store lock"))?;
            // Read under the store's lock, so no older figure is written last.
            let rooms = self
                .rooms_of(owner)
                .map_err(|_status| io::Error::other("ownership table lock"))?;
            store.mark(owner, upto, Some(&rooms))?;
        }
        if let Some(touched) = lock(&self.table)
            .map_err(|_status| io::Error::other("ownership table lock"))?
            .touched
            .get_mut(&owner)
        {
            touched.written(upto.0);
        }
        Ok(())
    }

    /// What is left of the room of each grant of `owner`.
    fn rooms_of(&self, owner: OwnerId) -> Result<Vec<Promise>> {
        let table = lock(&self.table)?;
        let server = &table.server;
        let grants = server.grants.iter().filter(|grant| grant.owner == owner);
        Ok(grants
            .map(|grant| Promise {
                number: grant.number,
                left: left_of(&server.rooms, grant.number),
            })
            .collect())
    }

    fn touched_by(&self, owner: OwnerId) -> io::Result<Vec<Arc<File>>> {
        let table =
            lock(&self.table).map_err(|_status| io::Error::other("ownership table lock"))?;
        Ok(table
            .touched
            .get(&owner)
            .map(Touched::files)
            .unwrap_or_default())
    }

    /// Change `at` of `owner` is about to write to `id`: hold the file for the
    /// next sync, opened by `open` before the write. With [`touched::HELD`]
    /// held, those are written out first; the next mark covers them.
    pub(super) fn touching(
        &self,
        owner: OwnerId,
        id: ObjectId,
        at: u64,
        open: impl FnOnce() -> Result<File>,
    ) -> Result<Arc<File>> {
        let full = {
            let mut table = lock(&self.table)?;
            let touched = table.touched.entry(owner).or_default();
            if let Some(file) = touched.again(id, at) {
                return Ok(file);
            }
            touched.full()
        };
        if full {
            // This owner's changes run one at a time: none of these is being
            // written.
            let written = self
                .touched_by(owner)
                .and_then(|files| touched::write_out(&files));
            if let Err(e) = written {
                report(format_args!("an owner's writes not written out: {e}"));
                return Err(IO);
            }
            if let Some(touched) = lock(&self.table)?.touched.get_mut(&owner) {
                touched.written(at.saturating_sub(1));
            }
        }
        let file = Arc::new(open()?);
        lock(&self.table)?
            .touched
            .entry(owner)
            .or_default()
            .hold(id, Arc::clone(&file), at);
        Ok(file)
    }

    fn persist(&self, generation: u64) -> Result<()> {
        let mut store = lock(&self.store)?;
        if store.written() >= generation {
            return Ok(());
        }
        let (generation, bytes) = {
            let table = lock(&self.table)?;
            (table.generation, store::encode(&table.server))
        };
        let bytes = bytes.map_err(|_malformed| SERVERFAULT)?;
        store.write(generation, &bytes).map_err(|e| {
            report(format_args!("ownership table not written: {e}"));
            SERVERFAULT
        })
    }

    /// Grace is over once no NFS client is still reclaiming and every owner
    /// has said HELLO, or has had a lease to do so. State alone does not say:
    /// a planned restart has no grace of its own. An owner that did not come
    /// is then lapsed.
    fn end_grace(&self, core: &Core) -> Result<()> {
        let now = self.now();
        {
            let table = lock(&self.table)?;
            let server = &table.server;
            if !server.grace || (now.0 < server.lease.0 && !server.logs.iter().all(|log| log.heard))
            {
                return Ok(());
            }
        }
        if core.in_grace() {
            return Ok(());
        }
        let effects = {
            let mut table = lock(&self.table)?;
            let out = table.step(Event::GraceOver, now);
            Self::effects(&mut table, &out.proceed, false)
        };
        self.apply(core, effects)?;
        Ok(())
    }

    /// A plain request of `client` is about to reach `reach`. It runs only if
    /// no grant is in the way, and is remembered in `pass` until it is
    /// dropped. NFS4ERR_DELAY otherwise. `false`: a name was taken away since
    /// it was read, and it must be read again.
    pub(crate) fn access(
        &self,
        core: &Core,
        pass: &mut Running<'_>,
        client: ClientId,
        reach: Reach,
    ) -> Result<bool> {
        let Reach {
            touched,
            moved,
            unnamed,
            taking,
            seen,
            lost,
        } = reach;
        let unknown = touched
            .iter()
            .chain(&unnamed)
            .chain(&moved)
            .filter(|node| node.is_empty())
            .count();
        // Only with every unknown file told apart may a grant be ruled out.
        let narrow = unknown > 0 && lost.len() >= unknown;
        if unknown > 0 {
            self.index_wanted.store(true, Ordering::Relaxed);
        }
        if taking.is_empty() && self.looks.admit(pass, client, &touched)? {
            return Ok(true);
        }
        self.end_grace(core)?;
        // A lapsed owner in the way ends, and only then is the access asked
        // again.
        for lapsed_looked_for in [false, true] {
            let now = self.now();
            let (admitted, effects, holders) = {
                let mut table = lock(&self.table)?;
                let who = Self::who(&table, client);
                let stale = !taking.is_empty() && table.moved != seen;
                let mut admitted = true;
                let mut again = false;
                let mut proceed = Vec::new();
                for (nodes, folders) in [(&touched, false), (&unnamed, false), (&moved, true)] {
                    let moves = server::moves_below(folders);
                    if nodes.is_empty() || !admitted {
                        continue;
                    }
                    let asked = if narrow && !stale {
                        table.asked_at(who, nodes, &lost)
                    } else {
                        nodes.clone()
                    };
                    if asked.is_empty() {
                        continue;
                    }
                    let out = table.step(
                        Event::Access {
                            who,
                            touched: asked,
                            moves,
                            stale,
                        },
                        now,
                    );
                    admitted = matches!(out.reply, Reply::Admit);
                    again |= matches!(out.reply, Reply::Again);
                    proceed.extend(out.proceed);
                }
                if admitted {
                    table.remember(pass, &touched, &unnamed, &moved, &taking);
                }
                let holders: Vec<(OwnerId, ClientId, Millis)> = if admitted || lapsed_looked_for {
                    Vec::new()
                } else {
                    table.holders()
                };
                let effects = Self::effects(&mut table, &proceed, !admitted && !again);
                (
                    admitted.then_some(true).or(again.then_some(false)),
                    effects,
                    holders,
                )
            };
            self.apply(core, effects)?;
            if let Some(admitted) = admitted {
                return Ok(admitted);
            }
            let lapsed = self.over_among(core, holders);
            if lapsed.is_empty() {
                break;
            }
            self.lapse(core, lapsed)?;
        }
        Err(DELAY)
    }

    /// Those of `holders` whose time is up, to be ended.
    fn over_among(&self, core: &Core, holders: Vec<(OwnerId, ClientId, Millis)>) -> Vec<OwnerId> {
        let now = self.now();
        holders
            .into_iter()
            .filter(|(_, client, heard)| {
                core.client_lapsed(*client) && holder_over(core.client_gone(*client), *heard, now)
            })
            .map(|(owner, _, _)| owner)
            .collect()
    }

    /// How many requests that moved or removed something have ended.
    pub(crate) fn moves_ended(&self) -> Result<u64> {
        Ok(lock(&self.table)?.moved)
    }

    /// [`Self::access`] for a request that moves nothing, answered only if the
    /// copy of the grants admits it: never waits for the disk or a step.
    pub(crate) fn admit_on_copy(
        &self,
        pass: &mut Running<'_>,
        client: ClientId,
        touched: &Vec<Node>,
    ) -> Result<bool> {
        self.looks.admit(pass, client, touched)
    }

    fn lapse(&self, core: &Core, owners: Vec<OwnerId>) -> Result<()> {
        let now = self.now();
        let effects = {
            let mut table = lock(&self.table)?;
            let mut proceed = Vec::new();
            for owner in owners {
                proceed.extend(table.step(Event::Lapsed { owner }, now).proceed);
            }
            Self::effects(&mut table, &proceed, false)
        };
        self.apply(core, effects)?;
        Ok(())
    }

    /// Make durable what every owner's log has applied: before a planned
    /// restart, which then forgets no change.
    pub(crate) fn write_out(&self, core: &Core) -> Result<()> {
        let now = self.now();
        let effects = {
            let mut table = lock(&self.table)?;
            let behind: Vec<(OwnerId, Position)> = table
                .server
                .logs
                .iter()
                .filter(|log| log.applied.0 > log.durable.0)
                .map(|log| (log.owner, log.applied))
                .collect();
            for (owner, upto) in behind {
                table.step(Event::Sync { owner, upto }, now);
            }
            Self::effects(&mut table, &[], false)
        };
        self.apply(core, effects)?;
        Ok(())
    }

    /// The owner `client` is and the folders it is lent, if it is one with a
    /// grant.
    pub(crate) fn lent_to(&self, client: ClientId) -> Option<(OwnerId, Vec<(GrantId, Node)>)> {
        let (owner, lent) = self.looks.lent_to(client)?;
        let lent = lent.into_iter().map(|g| (g.number, g.node)).collect();
        Some((owner, lent))
    }

    /// Bring the copy plain requests look at up to date with the table.
    fn publish(&self) -> Result<()> {
        let now = View::of(&*lock(&self.table)?);
        if self.looks.says(&now) {
            return Ok(());
        }
        // Read again with the copy held, as a grant may have come between.
        let mut view = self.looks.exclude()?;
        *view = View::of(&*lock(&self.table)?);
        Ok(())
    }

    /// The connection `conn` closed: its owner keeps what it has.
    pub(crate) fn closed(&self, conn: u64) {
        if let Ok(mut table) = lock(&self.table) {
            table.peers.retain(|_, peer| peer.conn != conn);
        }
        if let Err(status) = self.publish() {
            report(format_args!(
                "a closed connection not forgotten: {}",
                status.0
            ));
        }
    }
}
