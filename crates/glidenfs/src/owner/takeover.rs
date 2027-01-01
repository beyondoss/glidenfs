//! One export's ownership, carried to the process that serves it next
//! (`server::takeover`): the same instance, so that no holder says HELLO
//! again, claims anything back, or has a change run twice or lost. The table,
//! what each owner's log made, and the files it wrote that no sync covers yet,
//! whose descriptors go as descriptors: a failed write-out is told once, to
//! the open file description that was there.
//!
//! Left behind, as after a restart, is what is only looked up again: the
//! descriptors kept between changes, the chains, and the indexes of lent
//! folders. A recall is sent again at once.
use super::{
    Ownership, Peer, Table, Walking,
    applied::{Handed, Made},
    index::Indexes,
    kept::Kept,
    looks::{Looks, View},
    parents::{CarriedReached, Parents, Reached},
    push::Pusher,
    refusal, store,
    touched::{Touched, Written},
};
use crate::{
    account::Account,
    core::ObjectId,
    report::Counter,
    sync::{Rank, Ranked, RankedRw, lock},
    volume::{DurableDirectory, Walk},
};
use glidenfs_kernels::{
    identity::{self, Policy},
    ownership::{
        Boot, GrantId, Millis, NodeId, OwnerId, Position, Principal,
        redo::{Batch, Class, Name, Touch},
        room::{Disk, Promise, Taken, promised},
        server::{Cooled, Failure, Grant, Log, Server, Sleeper, Stall, Waiter},
    },
};
use glidenfs_state::ClientId;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64},
    },
    time::{Duration, Instant},
};

/// An owner that had said HELLO, and the connection it did so on.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct CarriedPeer {
    owner: u128,
    client: u64,
    principal: u64,
    conn: u64,
    boot: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedGrant {
    number: u64,
    owner: u128,
    principal: u64,
    node: Vec<u64>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedLog {
    owner: u128,
    principal: u64,
    boot: u64,
    started: u64,
    applied: u64,
    durable: u64,
    failed: Option<(u64, u32)>,
    unsaved: bool,
    ending: bool,
    lapsed: bool,
    fenced: Option<u64>,
    heard: bool,
    asked: u64,
    flushing: bool,
    restarted: bool,
}

/// `ownership::server::Server`, field by field.
#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedServer {
    last: u64,
    grants: Vec<CarriedGrant>,
    logs: Vec<CarriedLog>,
    floor: u64,
    recalled: Vec<u64>,
    /// Who, where, whether it moves, until when.
    waiters: Vec<(u128, Vec<u64>, bool, u64)>,
    cooled: Vec<(Vec<u64>, bool, u64)>,
    /// Number, since, moved, asked.
    stalls: Vec<[u64; 4]>,
    /// Number, blocks, inodes.
    rooms: Vec<[u64; 3]>,
    /// Owner, number, cut, the blocks and inodes before it and after.
    taken: Vec<(u128, u64, u64, [u64; 4])>,
    sleeping: Vec<(u128, u64)>,
    grace: bool,
    lease: u64,
}

/// One change under the mark: whether it is of names, its names (folder and
/// name), and its objects.
type CarriedTouch = (bool, Vec<(u64, u64)>, Vec<u64>);

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedMade {
    owner: u128,
    created: Vec<(u64, u64, ObjectId)>,
    kept: Vec<(u64, ObjectId)>,
    held: Vec<ObjectId>,
    /// Grant, open, lock-owner.
    handed: Vec<(u64, u64, Option<u64>)>,
    restored: bool,
    /// The batch under the mark, change by change.
    batch: Vec<CarriedTouch>,
}

/// One file an owner wrote that no sync covers yet.
#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedWritten {
    owner: u128,
    id: ObjectId,
    at: u64,
    lost: bool,
    /// Its place among the descriptors the server passes.
    file: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedOwners {
    server: CarriedServer,
    generation: u64,
    written: u64,
    peers: Vec<CarriedPeer>,
    gone: Vec<u128>,
    clients: Vec<(u128, u64)>,
    heard: Vec<(u128, u64)>,
    walks: Vec<(u64, Walk)>,
    stuck: Vec<(u128, u64, u32)>,
    unswept: bool,
    next_running: u64,
    moved: u64,
    owed: Vec<u128>,
    touched: Vec<CarriedWritten>,
    flushes: Vec<(u128, u64)>,
    marks: Vec<(u128, u64)>,
    sleepers: Vec<(u64, Vec<u128>)>,
    watched: bool,
    instance: u64,
    /// Milliseconds its clock has run.
    age: u64,
    made: Vec<CarriedMade>,
    parents: Vec<(ObjectId, ObjectId)>,
    reached: Vec<CarriedReached>,
}

fn broken(what: &str) -> io::Error {
    io::Error::other(format!("ownership: {what}"))
}

fn nodes(node: &[NodeId]) -> Vec<u64> {
    node.iter().map(|n| n.0).collect()
}

fn node(carried: Vec<u64>) -> Vec<NodeId> {
    carried.into_iter().map(NodeId).collect()
}

fn carried_server(server: &Server) -> CarriedServer {
    // By name, so that a field the kernel gains is not left behind unseen.
    let Server {
        last,
        grants,
        logs,
        floor,
        recalled,
        waiters,
        cooled,
        stalls,
        rooms,
        taken,
        sleeping,
        grace,
        lease,
    } = server;
    CarriedServer {
        last: last.0,
        grants: grants.iter().map(carried_grant).collect(),
        logs: logs.iter().map(carried_log).collect(),
        floor: floor.0,
        recalled: recalled.iter().map(|g| g.0).collect(),
        waiters: waiters.iter().map(carried_waiter).collect(),
        cooled: cooled
            .iter()
            .map(|c| {
                let Cooled { node, whole, until } = c;
                (nodes(node), *whole, until.0)
            })
            .collect(),
        stalls: stalls.iter().map(carried_stall).collect(),
        rooms: rooms
            .iter()
            .map(|r| [r.number.0, r.left.blocks, r.left.inodes])
            .collect(),
        taken: taken.iter().map(carried_taken).collect(),
        sleeping: sleeping.iter().map(|s| (s.owner.0, s.boot.0)).collect(),
        grace: *grace,
        lease: lease.0,
    }
}

fn carried_grant(grant: &Grant) -> CarriedGrant {
    let Grant {
        number,
        owner,
        principal,
        node,
    } = grant;
    CarriedGrant {
        number: number.0,
        owner: owner.0,
        principal: principal.0,
        node: nodes(node),
    }
}

fn carried_waiter(waiter: &Waiter) -> (u128, Vec<u64>, bool, u64) {
    let Waiter {
        who,
        node,
        moves,
        until,
    } = waiter;
    (who.0, nodes(node), *moves, until.0)
}

fn carried_stall(stall: &Stall) -> [u64; 4] {
    let Stall {
        number,
        since,
        moved,
        asked,
    } = stall;
    [number.0, since.0, moved.0, asked.0]
}

fn carried_taken(taken: &Taken) -> (u128, u64, u64, [u64; 4]) {
    let Taken {
        owner,
        number,
        cut,
        before,
        after,
    } = taken;
    let took = [before.blocks, before.inodes, after.blocks, after.inodes];
    (owner.0, number.0, cut.0, took)
}

fn carried_log(log: &Log) -> CarriedLog {
    let Log {
        owner,
        principal,
        boot,
        started,
        applied,
        durable,
        failed,
        unsaved,
        ending,
        lapsed,
        fenced,
        heard,
        asked,
        flushing,
        restarted,
    } = *log;
    CarriedLog {
        owner: owner.0,
        principal: principal.0,
        boot: boot.0,
        started: started.0,
        applied: applied.0,
        durable: durable.0,
        failed: failed.map(|f| (f.position.0, f.errno)),
        unsaved,
        ending,
        lapsed,
        fenced: fenced.map(|at| at.0),
        heard,
        asked: asked.0,
        flushing,
        restarted,
    }
}

fn taken_log(log: CarriedLog) -> Log {
    Log {
        owner: OwnerId(log.owner),
        principal: Principal(log.principal),
        boot: Boot(log.boot),
        started: Position(log.started),
        applied: Position(log.applied),
        durable: Position(log.durable),
        failed: log.failed.map(|(position, errno)| Failure {
            position: Position(position),
            errno,
        }),
        unsaved: log.unsaved,
        ending: log.ending,
        lapsed: log.lapsed,
        fenced: log.fenced.map(Millis),
        heard: log.heard,
        asked: Position(log.asked),
        flushing: log.flushing,
        restarted: log.restarted,
    }
}

fn taken_server(from: CarriedServer) -> Server {
    let disk = |blocks, inodes| Disk { blocks, inodes };
    Server {
        last: GrantId(from.last),
        grants: from
            .grants
            .into_iter()
            .map(|g| Grant {
                number: GrantId(g.number),
                owner: OwnerId(g.owner),
                principal: Principal(g.principal),
                node: node(g.node),
            })
            .collect(),
        logs: from.logs.into_iter().map(taken_log).collect(),
        floor: Position(from.floor),
        recalled: from.recalled.into_iter().map(GrantId).collect(),
        waiters: from
            .waiters
            .into_iter()
            .map(|(who, at, moves, until)| Waiter {
                who: OwnerId(who),
                node: node(at),
                moves,
                until: Millis(until),
            })
            .collect(),
        cooled: from
            .cooled
            .into_iter()
            .map(|(at, whole, until)| Cooled {
                node: node(at),
                whole,
                until: Millis(until),
            })
            .collect(),
        stalls: from
            .stalls
            .into_iter()
            .map(|[number, since, moved, asked]| Stall {
                number: GrantId(number),
                since: Millis(since),
                moved: Millis(moved),
                asked: Millis(asked),
            })
            .collect(),
        rooms: from
            .rooms
            .into_iter()
            .map(|[number, blocks, inodes]| Promise {
                number: GrantId(number),
                left: disk(blocks, inodes),
            })
            .collect(),
        taken: from
            .taken
            .into_iter()
            .map(|(owner, number, cut, [a, b, c, d])| Taken {
                owner: OwnerId(owner),
                number: GrantId(number),
                cut: Position(cut),
                before: disk(a, b),
                after: disk(c, d),
            })
            .collect(),
        sleeping: from
            .sleeping
            .into_iter()
            .map(|(owner, boot)| Sleeper {
                owner: OwnerId(owner),
                boot: Boot(boot),
            })
            .collect(),
        grace: from.grace,
        lease: Millis(from.lease),
    }
}

fn carried_made(owner: OwnerId, made: &Made) -> CarriedMade {
    CarriedMade {
        owner: owner.0,
        created: made
            .created
            .iter()
            .map(|(&id, &(at, object))| (id, at, object))
            .collect(),
        kept: made
            .kept
            .iter()
            .map(|(&id, &object)| (id, object))
            .collect(),
        held: made.held.iter().copied().collect(),
        handed: made
            .handed
            .iter()
            .map(|h| (h.grant.0, h.open, h.lock_owner))
            .collect(),
        restored: made.restored,
        batch: made
            .batch
            .entries()
            .iter()
            .map(|change| {
                let names = change.names.iter().map(|n| (n.folder.0, n.name)).collect();
                (
                    matches!(change.class, Class::Names),
                    names,
                    nodes(&change.objects),
                )
            })
            .collect(),
    }
}

fn taken_made(from: CarriedMade) -> Made {
    let mut batch = Batch::new();
    for (names, of, objects) in from.batch {
        batch.join(Touch {
            class: if names { Class::Names } else { Class::Data },
            names: of
                .into_iter()
                .map(|(folder, name)| Name {
                    folder: NodeId(folder),
                    name,
                })
                .collect(),
            objects: node(objects),
        });
    }
    Made {
        created: from
            .created
            .into_iter()
            .map(|(id, at, object)| (id, (at, object)))
            .collect(),
        kept: from.kept.into_iter().collect(),
        held: from.held.into_iter().collect(),
        handed: from
            .handed
            .into_iter()
            .map(|(grant, open, lock_owner)| Handed {
                grant: GrantId(grant),
                open,
                lock_owner,
            })
            .collect(),
        restored: from.restored,
        batch,
    }
}

/// The files no sync covers, each under the place of its descriptor.
fn carried_touched(
    of: &HashMap<OwnerId, Touched>,
) -> io::Result<(Vec<CarriedWritten>, Vec<Arc<Written>>)> {
    let mut files = Vec::new();
    let mut touched = Vec::new();
    for (owner, held) in of {
        for (id, at, file) in held.held() {
            touched.push(CarriedWritten {
                owner: owner.0,
                id,
                at,
                lost: file.unheard()?,
                file: u32::try_from(files.len()).map_err(io::Error::other)?,
            });
            files.push(Arc::clone(file));
        }
    }
    Ok((touched, files))
}

/// The written files by their owners, each with the descriptor carried for it.
fn taken_touched(
    account: &Arc<Account>,
    carried: Vec<CarriedWritten>,
    files: Vec<File>,
) -> io::Result<HashMap<OwnerId, Touched>> {
    let mut files: Vec<_> = files.into_iter().map(Some).collect();
    let mut touched: HashMap<OwnerId, Touched> = HashMap::new();
    for written in carried {
        let file = usize::try_from(written.file)
            .ok()
            .and_then(|at| files.get_mut(at)?.take())
            .ok_or_else(|| broken("a written file is missing"))?;
        let charge = account
            .owners_data()
            .ok_or_else(|| broken("no descriptor for a written file"))?;
        let file = Written::adopted(file, written.lost, charge);
        touched
            .entry(OwnerId(written.owner))
            .or_default()
            .hold(written.id, file, written.at);
    }
    Ok(touched)
}

/// The table as it was, but for the connections of its owners: each is put
/// back when it is taken up ([`Ownership::returned`]).
fn taken_table(
    account: &Arc<Account>,
    carried: CarriedOwners,
    files: Vec<File>,
) -> io::Result<Table> {
    let server = taken_server(carried.server);
    account.owner_logs(server.logs.len());
    let touched = taken_touched(account, carried.touched, files)?;
    Ok(Table {
        server,
        generation: carried.generation,
        peers: HashMap::new(),
        clients: carried
            .clients
            .into_iter()
            .map(|(o, c)| (OwnerId(o), ClientId(c)))
            .collect(),
        gone: carried.gone.into_iter().map(OwnerId).collect(),
        heard: carried
            .heard
            .into_iter()
            .map(|(o, at)| (OwnerId(o), Millis(at)))
            .collect(),
        walks: carried
            .walks
            .into_iter()
            .map(|(grant, walk)| (grant, Walking::Here(walk)))
            .collect(),
        ended: Counter::new(),
        refused: Counter::new(),
        grant_refused: std::array::from_fn::<_, { refusal::REASONS }, _>(|_| Counter::new()),
        postponed: Counter::new(),
        over_room: Counter::new(),
        stuck: carried
            .stuck
            .into_iter()
            .map(|(o, at, errno)| (OwnerId(o), (Position(at), errno)))
            .collect(),
        overdue: Counter::new(),
        unswept: carried.unswept,
        running: BTreeMap::new(),
        next_running: carried.next_running,
        moved: carried.moved,
        recalled: HashMap::new(),
        asked: HashMap::new(),
        owed: carried.owed.into_iter().map(OwnerId).collect(),
        touched,
        kept: Kept::default(),
        indexes: Indexes::charged(Arc::clone(account)),
        waiting: HashSet::new(),
        flushes: carried
            .flushes
            .into_iter()
            .map(|(o, at)| (OwnerId(o), Position(at)))
            .collect(),
        marks: carried
            .marks
            .into_iter()
            .map(|(o, at)| (OwnerId(o), Position(at)))
            .collect(),
        sleepers: carried
            .sleepers
            .into_iter()
            .map(|(p, of)| (Principal(p), of.into_iter().map(OwnerId).collect()))
            .collect(),
        returning: carried.peers,
    })
}

impl Ownership {
    /// What each owner's log made. The logs come out of the map first: none is
    /// locked under it.
    fn carried_logs(&self) -> io::Result<Vec<CarriedMade>> {
        let logs: Vec<_> = lock(&self.applying)
            .map_err(|_status| broken("a lock is broken"))?
            .iter()
            .map(|(&owner, log)| (owner, Arc::clone(log)))
            .collect();
        let mut made = Vec::new();
        for (owner, log) in logs {
            let held = log.try_lock().map_err(|_busy| broken("a log is in use"))?;
            made.push(carried_made(owner, &held));
        }
        Ok(made)
    }

    /// What a successor takes up, with the files no sync covers in the order
    /// it names them. The loop is paused and still.
    pub(crate) fn carry(&self) -> io::Result<(CarriedOwners, Vec<Arc<Written>>)> {
        let locked = |_status| broken("a lock is broken");
        let made = self.carried_logs()?;
        let written = lock(&self.store).map_err(locked)?.written();
        let table = lock(&self.table).map_err(locked)?;
        if !table.running.is_empty() {
            return Err(broken("a request still runs"));
        }
        let mut walks = Vec::with_capacity(table.walks.len());
        for (&grant, walk) in &table.walks {
            let Walking::Here(walk) = walk else {
                return Err(broken("a listing is out"));
            };
            walks.push((grant, walk.clone()));
        }
        let (touched, files) = carried_touched(&table.touched)?;
        let peers = table.peers.iter().map(|(owner, peer)| CarriedPeer {
            owner: owner.0,
            client: peer.client.0,
            principal: peer.principal.0,
            conn: peer.conn,
            boot: peer.boot,
        });
        let carried = CarriedOwners {
            server: carried_server(&table.server),
            generation: table.generation,
            written,
            peers: peers.collect(),
            gone: table.gone.iter().map(|o| o.0).collect(),
            clients: table.clients.iter().map(|(o, c)| (o.0, c.0)).collect(),
            heard: table.heard.iter().map(|(o, at)| (o.0, at.0)).collect(),
            walks,
            stuck: table
                .stuck
                .iter()
                .map(|(o, (at, errno))| (o.0, at.0, *errno))
                .collect(),
            unswept: table.unswept,
            next_running: table.next_running,
            moved: table.moved,
            owed: table.owed.iter().map(|o| o.0).collect(),
            touched,
            flushes: table.flushes.iter().map(|(o, at)| (o.0, at.0)).collect(),
            marks: table.marks.iter().map(|(o, at)| (o.0, at.0)).collect(),
            sleepers: table
                .sleepers
                .iter()
                .map(|(p, of)| (p.0, of.iter().map(|o| o.0).collect()))
                .collect(),
            watched: self.watched(),
            instance: self.instance,
            age: self.now().0,
            made,
            parents: self.parents.carry(),
            reached: self.reached.carry(),
        };
        Ok((carried, files))
    }

    /// The ownership of an instance that goes on. Nothing is read from the
    /// disk or written to it: what is carried says more than the table there.
    /// `files` are the descriptors [`Ownership::carry`] numbered.
    pub(crate) fn taken_up(
        directory: DurableDirectory,
        filesystem: File,
        policy: &Policy,
        account: Arc<Account>,
        mut carried: CarriedOwners,
        files: Vec<File>,
    ) -> io::Result<Self> {
        let made = std::mem::take(&mut carried.made);
        let parents_of = std::mem::take(&mut carried.parents);
        let reached_of = std::mem::take(&mut carried.reached);
        let (age, written) = (carried.age, carried.written);
        let (watched, instance) = (carried.watched, carried.instance);
        let table = taken_table(&account, carried, files)?;
        let applying = made
            .into_iter()
            .map(|made| {
                let owner = OwnerId(made.owner);
                let log = Arc::new(Ranked::new(Rank::OwnerLog, taken_made(made)));
                (owner, log)
            })
            .collect();
        let kept_room = promised(&table.server.grants, &table.server.rooms, None);
        let parents = Parents::default();
        parents.restore(parents_of);
        let reached = Reached::default();
        reached.restore(reached_of);
        let origin = Instant::now()
            .checked_sub(Duration::from_millis(age))
            .ok_or_else(|| broken("a clock older than this machine"))?;
        Ok(Self {
            looks: Looks::new(View::of(&table)),
            account,
            table: Ranked::new(Rank::OwnerTable, table),
            store: Ranked::new(Rank::OwnerStore, store::Store::at(directory, written)),
            gate: RankedRw::new(Rank::OwnersGate, ()),
            watched: AtomicBool::new(watched),
            lends: identity::lends(policy),
            kept_most: super::kept_most(),
            kept_blocks: AtomicU64::new(kept_room.blocks),
            kept_inodes: AtomicU64::new(kept_room.inodes),
            parents,
            index_wanted: AtomicBool::new(false),
            reached,
            instance,
            applying: Ranked::new(Rank::OwnerApplying, applying),
            filesystem,
            origin,
            #[cfg(test)]
            skipped: AtomicU64::new(0),
        })
    }

    /// The connection `conn` has been taken up: the owners that were on it are
    /// reached through `pusher` again.
    pub(crate) fn returned(&self, conn: u64, pusher: &Arc<dyn Pusher>) -> io::Result<()> {
        {
            let mut table = lock(&self.table).map_err(|_status| broken("a lock is broken"))?;
            let Table {
                peers, returning, ..
            } = &mut *table;
            returning.retain(|carried| {
                if carried.conn != conn {
                    return true;
                }
                let peer = Peer {
                    client: ClientId(carried.client),
                    principal: Principal(carried.principal),
                    conn,
                    boot: carried.boot,
                    pusher: Arc::clone(pusher),
                };
                peers.insert(OwnerId(carried.owner), peer);
                false
            });
        }
        self.publish()
            .map_err(|status| broken(&format!("not published: {}", status.0)))
    }
}
