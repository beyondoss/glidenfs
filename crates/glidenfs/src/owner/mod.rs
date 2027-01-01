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
//! restart HELLO answers the mark as it was found, the holder decides from its
//! own log what each change needs (`redo::repeat` and `redo::step`), and sends
//! it with that decision. The server keeps nothing of the holder's while it
//! does: what the log made is looked up as asked (FIND). **This rests on ext4 keeping
//! the order of metadata operations**: what survives a crash is every change up
//! to the mark and some first ones of the batch after it, the mark's attribute
//! included, since it is on the same file system as the export.
//!
//! The program is off unless the server is started with `--owners`.
mod adopt;
pub(crate) mod applied;
mod apply;
mod calls;
mod durable;
mod ends;
mod find;
pub(crate) mod index;
mod kept;
mod listing;
mod looks;
pub(crate) mod parents;
mod plain;
pub(crate) mod push;
mod refusal;
pub(crate) mod replay;
mod room;
pub(crate) mod rpc;
mod store;
mod table;
mod takeover;
pub(crate) mod touched;

use crate::metrics::{Now, Part, Refused, Why};
use crate::sync::{Rank, Ranked, RankedRw};
use index::Indexes;
use kept::Kept;
use looks::{Looks, View};
use parents::{Parents, Reached};
use plain::Claim;
pub(crate) use plain::{Pass, Reach, Running};
pub(crate) use push::{Pusher, StreamPusher};
pub(crate) use refusal::REFUSALS;
pub(crate) use takeover::CarriedOwners;
use touched::{Idle, Touched, Written};

use crate::{
    account::Account,
    core::{Core, ObjectId},
    report::{Counter, report},
    status::{DELAY, SERVERFAULT},
    sync::lock,
    volume::{DurableDirectory, Walk},
    xdr::Result,
};
use glidenfs_kernels::{
    identity::{self, Policy},
    ownership::{
        GrantId, KEPT_MOST, Millis, Node, OwnerId, Position, Principal,
        expiry::holder_over,
        grace_over, overlaps,
        parents::read_again,
        room::{Disk, Promise, promised},
        server::{self, Event, Out, Reply, Server},
    },
};
use glidenfs_state::ClientId;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io,
    sync::{
        Arc, RwLockReadGuard,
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
    /// Changes past their grant's room, ended with NOSPC.
    over_room: Counter,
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
    /// When each grant not yet back was first asked for: what an operator
    /// reads. `recalled` is when it was last sent.
    asked: HashMap<u64, Instant>,
    /// Owners whose PROCEED was not sent: their connection took no data.
    owed: HashSet<OwnerId>,
    /// What each owner wrote that no sync covers yet.
    touched: HashMap<OwnerId, Touched>,
    kept: Kept,
    pub(crate) indexes: Indexes,
    /// Grants whose ADOPT was told to wait: their holders answer nothing more
    /// under them.
    waiting: HashSet<GrantId>,
    /// What the kernel asked to have made durable and nobody has taken yet.
    flushes: Vec<(OwnerId, Position)>,
    /// The mark HELLO answers each owner whose log was read from disk: read
    /// and cut at its first HELLO, and the same ever after.
    marks: HashMap<OwnerId, Position>,
    /// The owners each sandbox announced a sleep of, the latest last.
    sleepers: HashMap<Principal, Vec<OwnerId>>,
    /// Owners a predecessor had on connections this server has not taken up
    /// yet ([`Ownership::returned`]).
    returning: Vec<takeover::CarriedPeer>,
}

/// A walk, or the call that has it.
enum Walking {
    Here(Walk),
    Out,
}

impl Ownership {
    /// For an operator: what is lent, what is asked back, and what was not
    /// lent. The table is not waited for.
    pub(crate) fn measure(&self, now: &Now) {
        let Ok(table) = self.table.try_lock() else {
            return now.unread(Part::Lending);
        };
        now.grants.set(table.server.grants.len());
        now.asked.set(table.asked.len());
        let oldest = table.asked.values().min();
        now.oldest_ask.set(oldest.map(Instant::elapsed));
        for (why, count) in table.grant_refused.iter().enumerate() {
            if let Some(not_lent) = now.not_lent.of(Why(why)) {
                not_lent.set(count.get());
            }
        }
        now.refused(Refused::Index, &table.indexes.refused);
    }
}

/// One export's ownership.
pub(crate) struct Ownership {
    pub(crate) table: Ranked<Table>,
    /// What the volume may hold open.
    account: Arc<Account>,
    looks: Looks,
    store: Ranked<store::Store>,
    /// Plain requests hold it while no owner has come, so that the first HELLO
    /// can wait for those that did not say what they touch.
    gate: RankedRw<()>,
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
    /// What HELLO answers, another at every start.
    instance: u64,
    /// One lock per owner, taken through [`Self::log_of`].
    pub(crate) applying: Ranked<HashMap<OwnerId, Arc<Ranked<applied::Made>>>>,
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
        account: Arc<Account>,
    ) -> io::Result<Self> {
        let lends = identity::lends(policy);
        let mut store = store::Store::new(directory);
        store.provision()?;
        let (server, watched) = store.load(lease, lends)?;
        crate::watch::tell(&crate::watch::Fact::Loaded { table: &server });
        // A stop between a log's end and its mark's removal left the file.
        for owner in store.marked_owners()? {
            if !server.logs.iter().any(|log| log.owner == owner) {
                store.remove_mark(owner)?;
            }
        }
        let kept_room = promised(&server.grants, &server.rooms, None);
        // What an earlier instance left is taken as it is, past the pool too.
        account.owner_logs(server.logs.len());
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
            over_room: Counter::new(),
            stuck: HashMap::new(),
            overdue: Counter::new(),
            // An earlier instance may have left kept files.
            unswept: true,
            running: BTreeMap::new(),
            next_running: 0,
            moved: 0,
            recalled: HashMap::new(),
            asked: HashMap::new(),
            owed: HashSet::new(),
            touched: HashMap::new(),
            kept: Kept::default(),
            indexes: Indexes::charged(Arc::clone(&account)),
            waiting: HashSet::new(),
            flushes: Vec::new(),
            marks: HashMap::new(),
            sleepers: HashMap::new(),
            returning: Vec::new(),
        };
        Ok(Self {
            looks: Looks::new(View::of(&table)),
            account,
            table: Ranked::new(Rank::OwnerTable, table),
            store: Ranked::new(Rank::OwnerStore, store),
            gate: RankedRw::new(Rank::OwnersGate, ()),
            watched: AtomicBool::new(watched),
            lends,
            kept_most: kept_most(),
            kept_blocks: AtomicU64::new(kept_room.blocks),
            kept_inodes: AtomicU64::new(kept_room.inodes),
            parents: Parents::default(),
            index_wanted: AtomicBool::new(false),
            reached: Reached::default(),
            instance: u64::from_be_bytes(crate::random::random()?),
            applying: Ranked::new(Rank::OwnerApplying, HashMap::new()),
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
    pub(crate) fn log_for_test(&self, owner: OwnerId) -> Result<Arc<Ranked<applied::Made>>> {
        Ok(Arc::clone(
            lock(&self.applying)?
                .entry(owner)
                .or_insert_with(applied::Made::lockable),
        ))
    }

    /// Whether somebody has come for `log`, which the caller holds: it has
    /// taken it out of the map, or waits for it with the map in hand.
    #[cfg(test)]
    pub(crate) fn log_waited_for_for_test(&self, log: &Arc<Ranked<applied::Made>>) -> bool {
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

    /// Grace is over once no NFS client is still reclaiming and every owner
    /// has said HELLO, or has had a lease to do so. State alone does not say:
    /// a planned restart has no grace of its own. An owner that did not come
    /// is then lapsed.
    fn end_grace(&self, core: &Core) -> Result<()> {
        let now = self.now();
        {
            let table = lock(&self.table)?;
            let server = &table.server;
            let heard = server.logs.iter().all(|log| log.heard);
            if !grace_over(server.grace, now.0 >= server.lease.0, heard) {
                return Ok(());
            }
        }
        if core.in_grace() {
            return Ok(());
        }
        let effects = {
            let mut table = lock(&self.table)?;
            let out = table.step(Event::GraceOver, now);
            self.effects(&mut table, &out.proceed, false)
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
            self.effects(&mut table, &[], false)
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
