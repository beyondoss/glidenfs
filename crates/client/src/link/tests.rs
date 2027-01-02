//! Links over socket pairs against the server's own decisions
//! (`server::step`), with the connection cut and messages doubled.
use super::*;
use super::{
    recover::{Recovering, Step},
    talk::named,
};
use crate::{
    holder::{Draft, Owned},
    kept::{Geometry, Kept},
    ring::{Booted, Mount, Ring, Stamp},
    tree::Tree,
};
use glidenfs_kernels::ownership::room::{Disk as Free, Takes, left_of};
use glidenfs_kernels::ownership::{
    Boot, CrossId, Millis, NodeId, OwnerId as KernelOwner, Position, Principal,
    holder::{Answer as Said, Call, Event, Holder, Kind, Saved, log_end, saved},
    server::{self, Reply, Server},
    window::{WINDOW, keeps},
};
use glidenfs_wire::{
    attr::{Attr, FileType},
    codec::{Bytes, Xdr},
    owner::{
        self as wire, AdoptArgs, AdoptedOpen, Answer, Applied, Apply, ApplyArgs, FindArgs, Found,
        GrantArgs, Granted, Hello, HelloArgs, Known, List, Object, ReleaseArgs, Released,
        RenewArgs, Renewed, Room, SyncArgs, procedure,
    },
    status::{ACCESS, DELAY, STALE, STALE_CLIENT},
    xdr::{Input, Output, Status},
};
use std::{
    fs::File as Disk,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU8, AtomicU64, AtomicUsize},
};

const ROOT: NodeId = NodeId(1);
const LEASE: Millis = Millis(90_000);
/// The first wait for an answer of a test that loses or delays one.
const FIRST_WAIT: Duration = Duration::from_secs(2);
const BOOT: Boot = Boot(1);
/// The tests' time runs this much faster than the wall's.
const SPEED: u128 = 10;
const GEOMETRY: Geometry = Geometry {
    slots: 1,
    opens: 1,
    locks: 1,
    nodes: 64,
};

fn now(origin: Instant) -> Millis {
    Millis(u64::try_from(origin.elapsed().as_millis() * SPEED).unwrap_or(u64::MAX))
}

/// What goes wrong on the way, counted over every request the server reads.
#[derive(Clone, Copy, Default)]
struct Faults {
    /// Cut the connection at this request: before it runs, or after it ran and
    /// before its reply.
    cut: Option<(usize, bool)>,
    /// Run every request twice and send its reply twice.
    double: bool,
    /// Lose the first request of this procedure: the server never sees it and
    /// answers everything else.
    swallow: Option<u32>,
    /// Answer every request of this procedure only after this long.
    slow: Option<(u32, Duration)>,
}

struct Table {
    server: Server,
    /// Each change run, in order.
    ran: Vec<(KernelOwner, u64)>,
    adopted: Vec<u64>,
    /// HELLOs answered: one a connection.
    hellos: usize,
    /// The creates run: whose, where, and by which id.
    made: Vec<(KernelOwner, u64, Made)>,
    /// FINDs served.
    finds: usize,
    /// The file of each write and create run, by the id made here.
    wrote: Vec<u64>,
}

struct Far {
    table: Mutex<Table>,
    faults: Faults,
    origin: Instant,
    requests: AtomicUsize,
    swallowed: AtomicBool,
    /// Refuse every SYNC: what runs stays applied and not durable.
    no_sync: AtomicBool,
    /// Every RENEW answers that a grant is gone, one the holder no longer
    /// has: what else it names is renewed.
    name_gone_on_renew: AtomicBool,
    /// RENEWs served.
    renews: AtomicUsize,
    /// The answer to HELLO lists no grant, whatever the table has.
    unlisted: AtomicBool,
    /// The blocks a GRANT says it keeps.
    room: AtomicU64,
    /// HELLO answers that the server restarted.
    restarted: AtomicBool,
    /// The server's instance.
    instance: AtomicU64,
    /// The objects made are gone and forgotten: neither FIND nor a create
    /// sent again is answered with a handle.
    forgets: AtomicBool,
}

impl Far {
    fn new(faults: Faults) -> Arc<Self> {
        Arc::new(Self {
            table: Mutex::new(Table {
                server: Server::new(LEASE),
                ran: Vec::new(),
                adopted: Vec::new(),
                hellos: 0,
                made: Vec::new(),
                finds: 0,
                wrote: Vec::new(),
            }),
            faults,
            origin: Instant::now(),
            requests: AtomicUsize::new(0),
            swallowed: AtomicBool::new(false),
            no_sync: AtomicBool::new(false),
            name_gone_on_renew: AtomicBool::new(false),
            renews: AtomicUsize::new(0),
            unlisted: AtomicBool::new(false),
            room: AtomicU64::new(1 << 30),
            restarted: AtomicBool::new(false),
            instance: AtomicU64::new(1),
            forgets: AtomicBool::new(false),
        })
    }

    fn step(&self, event: server::Event) -> Reply {
        step(&mut lock(&self.table), event, now(self.origin))
    }

    fn ran(&self, owner: u128) -> Vec<u64> {
        let table = lock(&self.table);
        let theirs = table.ran.iter().filter(|(o, _)| o.0 == owner);
        theirs.map(|(_, seq)| *seq).collect()
    }
}

fn step(table: &mut Table, event: server::Event, at: Millis) -> Reply {
    let server = std::mem::replace(&mut table.server, Server::new(LEASE));
    let (server, out) = server::step(server, event, at);
    table.server = server;
    out.reply
}

/// Who a connection is, once it said HELLO.
#[derive(Clone, Copy)]
struct Peer {
    owner: KernelOwner,
    boot: Boot,
    session: SessionId,
}

/// Where the server dials from: the principal it attests.
struct Wire {
    far: Arc<Far>,
    principal: u64,
    /// Requests read from this sandbox.
    heard: Arc<AtomicUsize>,
}

impl Dial for Wire {
    fn dial(&self) -> io::Result<Pipe> {
        let (mine, theirs) = UnixStream::pair()?;
        let (far, principal) = (Arc::clone(&self.far), self.principal);
        let heard = Arc::clone(&self.heard);
        std::thread::spawn(move || serve(&far, theirs, principal, &heard));
        let (read, closer) = (mine.try_clone()?, mine.try_clone()?);
        Ok(Pipe {
            read: Box::new(read),
            ready: mine.try_clone()?.into(),
            write: Box::new(mine),
            close: Box::new(move || drop(closer.shutdown(Shutdown::Both))),
        })
    }
}

fn marked(body: &Output) -> Vec<u8> {
    let length = u32::try_from(body.0.len()).unwrap_or(0) | (1 << 31);
    [&length.to_be_bytes()[..], &body.0].concat()
}

fn serve(far: &Arc<Far>, mut stream: UnixStream, principal: u64, heard: &AtomicUsize) {
    let Ok(out) = stream.try_clone() else { return };
    let out = Arc::new(Mutex::new(out));
    let peer = Arc::new(Mutex::new(None));
    let done = Arc::new(AtomicBool::new(false));
    let pusher = {
        let (far, out, peer, done) = (far.clone(), out.clone(), peer.clone(), done.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let Some(known) = *lock(&peer) else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                if !push(&far, &out, known) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    };
    while let Ok(record) = rpc::read(&mut stream) {
        let mut x = Input(&record);
        let Ok(xid) = x.word() else { break };
        let Ok(kind) = x.word() else { break };
        // Our RECALL's reply.
        if kind != 0 {
            continue;
        }
        heard.fetch_add(1, Ordering::SeqCst);
        let number = far.requests.fetch_add(1, Ordering::SeqCst);
        let cut = far.faults.cut.filter(|(at, _)| *at == number);
        if matches!(cut, Some((_, false))) {
            break;
        }
        // rpcvers, program, version, then the procedure and the credential.
        let procedure = [x.word(), x.word(), x.word(), x.word()][3];
        let Ok(procedure) = procedure else { break };
        if far.faults.swallow == Some(procedure) && !far.swallowed.swap(true, Ordering::SeqCst) {
            continue;
        }
        let skip = |x: &mut Input<'_>| x.word().and_then(|_| x.opaque(400).map(|_| ()));
        if skip(&mut x).and_then(|()| skip(&mut x)).is_err() {
            break;
        }
        if let Some((of, wait)) = far.faults.slow
            && of == procedure
        {
            std::thread::sleep(wait);
        }
        let times = if far.faults.double { 2 } else { 1 };
        let replies: Vec<_> = (0..times)
            .map(|_| handle(far, &peer, principal, procedure, x.0))
            .collect();
        if cut.is_some() {
            break;
        }
        for results in replies {
            let mut reply = Output::default();
            reply.words(&[xid, 1, 0, 0, 0, 0]);
            reply.0.extend_from_slice(&results);
            if lock(&out).write_all(&marked(&reply)).is_err() {
                break;
            }
        }
    }
    done.store(true, Ordering::Release);
    drop(stream.shutdown(Shutdown::Both));
    drop(pusher.join());
}

/// One RECALL for each of the peer's grants being taken back.
fn push(far: &Far, out: &Mutex<UnixStream>, peer: Peer) -> bool {
    let back: Vec<u64> = {
        let table = lock(&far.table);
        let server = &table.server;
        let theirs = server.recalled.iter().filter(|n| {
            server
                .grants
                .iter()
                .any(|g| g.number == **n && g.owner == peer.owner)
        });
        theirs.map(|n| n.0).collect()
    };
    back.into_iter().all(|grant| {
        let mut call = Output::default();
        call.words(&[
            1 << 31,
            0,
            2,
            wire::PROGRAM,
            wire::VERSION,
            procedure::RECALL,
        ]);
        call.words(&[0, 0, 0, 0]);
        call.quad(grant);
        lock(out).write_all(&marked(&call)).is_ok()
    })
}

fn put<'a, T: Xdr<'a>>(answer: Answer<T>) -> Vec<u8> {
    let mut out = Output::default();
    if answer.encode(&mut out).is_err() {
        out.0.clear();
    }
    out.0
}

fn refused(status: Status) -> Vec<u8> {
    put(Answer::<()>::Refused(status))
}

fn position(boot: Boot, seq: Position) -> wire::Position {
    wire::Position {
        boot: wire::Boot(boot.0),
        seq: wire::Seq(seq.0),
    }
}

/// SYNC's answer, as the server makes it: what was spent is set aside again,
/// and the holder is told what is kept.
fn synced(
    table: &mut Table,
    owner: KernelOwner,
    boot: Boot,
    upto: Position,
    at: Millis,
) -> wire::Synced {
    let numbers: Vec<_> = table
        .server
        .grants
        .iter()
        .filter(|grant| grant.owner == owner)
        .map(|grant| grant.number)
        .collect();
    let free = Free {
        blocks: u64::MAX,
        inodes: u64::MAX,
    };
    for &number in &numbers {
        step(table, server::Event::Topped { number, free }, at);
    }
    let server = &table.server;
    let applied = server.logs.iter().find(|log| log.owner == owner);
    let kept = numbers.iter().map(|&number| {
        let left = left_of(&server.rooms, number);
        wire::Kept {
            grant: wire::GrantId(number.0),
            blocks: left.blocks,
            inodes: left.inodes,
        }
    });
    wire::Synced {
        at: position(boot, upto),
        applied: wire::Seq(applied.map_or(0, |log| log.applied.0)),
        kept: List::new(kept.collect()).unwrap_or_default(),
    }
}

/// The results of one call.
fn handle(
    far: &Far,
    peer: &Mutex<Option<Peer>>,
    principal: u64,
    procedure: u32,
    args: &[u8],
) -> Vec<u8> {
    let mut x = Input(args);
    let at = now(far.origin);
    let mut table = lock(&far.table);
    if procedure == procedure::HELLO {
        let Ok(hello) = HelloArgs::decode(&mut x) else {
            return Vec::new();
        };
        table.hellos += 1;
        return greet(&mut table, peer, principal, &hello, at, far);
    }
    let Some(Peer {
        owner,
        boot,
        session,
    }) = *lock(peer)
    else {
        return refused(STALE_CLIENT);
    };
    // Every call starts with the session, which the server knows the owner by.
    if args.get(..16) != Some(&session.0[..]) {
        return refused(STALE_CLIENT);
    }
    match procedure {
        procedure::SYNC if far.no_sync.load(Ordering::Acquire) => refused(DELAY),
        procedure::FIND => {
            let Ok(find) = FindArgs::decode(&mut x) else {
                return Vec::new();
            };
            table.finds += 1;
            let handles: Vec<Option<Handle>> = find
                .items
                .iter()
                .map(|item| {
                    let made = table.made.iter();
                    let mut theirs = made.filter(|(of, ..)| *of == owner);
                    let known = !far.forgets.load(Ordering::Acquire);
                    theirs
                        .any(|(.., id)| known && *id == item.id)
                        .then(|| handle_of(item.id))
                })
                .collect();
            let handles = handles.iter().map(|h| h.as_ref().map(|h| Bytes(&h.0)));
            put(Answer::Done(Found {
                handles: List::new(handles.collect()).unwrap_or_default(),
            }))
        }
        procedure::GRANT => {
            let Ok(grant) = GrantArgs::decode(&mut x) else {
                return Vec::new();
            };
            // The handle names the folder's fileid; the root has all.
            let fileid = grant.handle.0.first().copied().map_or(1, u64::from);
            let chain = vec![ROOT, NodeId(fileid)];
            let other = if fileid == 2 { 3 } else { 2 };
            let event = server::Event::Grant {
                grace: false,
                owner,
                principal: Principal(principal),
                boot,
                chain: chain.clone(),
                busy: vec![vec![ROOT, NodeId(other)]],
                held: Vec::new(),
                moving: Vec::new(),
                taking: Vec::new(),
                revoked: false,
                stale: false,
                free: Free {
                    blocks: u64::MAX,
                    inodes: u64::MAX,
                },
            };
            let granted = match step(&mut table, event, at) {
                Reply::Granted {
                    number,
                    depth,
                    upto,
                    ..
                } => Some(Granted {
                    grant: wire::GrantId(number.0),
                    applied: position(boot, upto),
                    node: List::new(chain.iter().take(depth).map(|n| n.0).collect())
                        .unwrap_or_default(),
                    ids: u32::MAX,
                    oldest: i64::MIN.cast_unsigned(),
                    newest: i64::MAX.cast_unsigned(),
                    keeps: 1 << 20,
                    room: Room {
                        opens: 1 << 20,
                        locks: 1 << 20,
                        blocks: far.room.load(Ordering::Acquire),
                        inodes: 1 << 20,
                    },
                }),
                _ => None,
            };
            put(Answer::Done(granted))
        }
        procedure::APPLY => {
            let Ok(apply) = ApplyArgs::decode(&mut x) else {
                return Vec::new();
            };
            let seq = Position(apply.at.seq.0);
            // As the server: a position of another boot than the session's is
            // refused.
            if apply.at.boot.0 != boot.0 {
                return refused(STALE);
            }
            let event = server::Event::Change {
                owner,
                boot,
                number: glidenfs_kernels::ownership::GrantId(apply.grant.0),
                seq,
                took: glidenfs_kernels::ownership::room::takes(apply.change.takes()),
            };
            // As the server: the id of a create is kept for the window.
            if let wire::Change::Create {
                parent: Object::Created { id },
                ..
            } = apply.change
            {
                let log = table.server.logs.iter().find(|log| log.owner == owner);
                let applied = log.map_or(Position(0), |log| log.applied);
                let next = applied.0 + 1 == seq.0;
                let kept = table.made.iter().any(|(of, create, made)| {
                    *of == owner && *made == id && keeps(Position(*create), applied)
                });
                if next && !kept {
                    return refused(STALE);
                }
            }
            let upto = match step(&mut table, event, at) {
                Reply::Apply { seq } => {
                    table.ran.push((owner, seq.0));
                    if let wire::Change::Write {
                        file: Object::Created { id },
                        ..
                    }
                    | wire::Change::Create { id, .. } = apply.change
                    {
                        table.wrote.push(id.0);
                    }
                    if let wire::Change::Create { id, .. } = apply.change {
                        table.made.push((owner, seq.0, id));
                    }
                    let finished = server::Event::Finished {
                        owner,
                        seq,
                        errno: None,
                        took: None,
                    };
                    step(&mut table, finished, at);
                    seq
                }
                Reply::Position { upto } => upto,
                Reply::Stale { .. } => return refused(STALE),
                _ => return refused(DELAY),
            };
            let known = !far.forgets.load(Ordering::Acquire);
            let theirs = table.made.iter().filter(|_| known);
            let theirs = theirs.filter(|(of, create, _)| *of == owner && *create == apply.at.seq.0);
            let handles: Vec<_> = theirs.map(|(.., id)| (*id, handle_of(*id))).collect();
            let made = handles.iter().map(|(id, handle)| Known {
                id: *id,
                handle: Bytes(&handle.0),
            });
            put(Answer::Done(Apply::Taken(Applied {
                upto: position(boot, upto),
                made: List::new(made.collect()).unwrap_or_default(),
            })))
        }
        procedure::SYNC => {
            let Ok(sync) = SyncArgs::decode(&mut x) else {
                return Vec::new();
            };
            let upto = Position(sync.upto.seq.0);
            let asked = step(&mut table, server::Event::Sync { owner, upto }, at);
            let Reply::Flush { upto, .. } = asked else {
                return refused(DELAY);
            };
            match step(&mut table, server::Event::SyncDone { owner, upto }, at) {
                Reply::Synced { upto } => {
                    put(Answer::Done(synced(&mut table, owner, boot, upto, at)))
                }
                _ => refused(DELAY),
            }
        }
        procedure::RELEASE => {
            let Ok(release) = ReleaseArgs::decode(&mut x) else {
                return Vec::new();
            };
            let number = glidenfs_kernels::ownership::GrantId(release.grant.0);
            match step(&mut table, server::Event::Release { owner, number }, at) {
                Reply::Released { .. } => put(Answer::Done(Released {
                    changed: List::default(),
                })),
                _ => refused(DELAY),
            }
        }
        procedure::RENEW => {
            let Ok(renew) = RenewArgs::decode(&mut x) else {
                return Vec::new();
            };
            let mut stale = Vec::new();
            for grant in renew.grants.iter() {
                let number = glidenfs_kernels::ownership::GrantId(grant.0);
                let reply = step(&mut table, server::Event::Renew { owner, number }, at);
                if !matches!(reply, Reply::Renewed { .. }) {
                    stale.push(*grant);
                }
            }
            if far.name_gone_on_renew.load(Ordering::Acquire) {
                stale.push(wire::GrantId(u64::MAX));
            }
            far.renews.fetch_add(1, Ordering::SeqCst);
            put(Answer::Done(Renewed {
                recalled: List::default(),
                stale: List::new(stale).unwrap_or_default(),
            }))
        }
        procedure::ADOPT => {
            let Ok(adopt) = AdoptArgs::decode(&mut x) else {
                return Vec::new();
            };
            let number = glidenfs_kernels::ownership::GrantId(adopt.grant.0);
            let reply = step(&mut table, server::Event::Adopt { owner, number }, at);
            if !matches!(reply, Reply::Adopted { .. }) {
                return refused(STALE);
            }
            for open in adopt.opens.iter() {
                if !table.adopted.contains(&open.id) {
                    table.adopted.push(open.id);
                }
            }
            let opens = adopt.opens.iter().map(|open| AdoptedOpen {
                id: open.id,
                stateid: [1; 16],
                change: 1,
            });
            put(Answer::Done(wire::Adopted {
                opens: List::new(opens.collect()).unwrap_or_default(),
                locks: List::default(),
            }))
        }
        procedure::SLEEP => {
            step(
                &mut table,
                server::Event::WillSleep { owner, boot: BOOT },
                at,
            );
            put(Answer::Done(()))
        }
        procedure::WOKE => {
            step(&mut table, server::Event::Woke { owner }, at);
            put(Answer::Done(()))
        }
        _ => refused(STALE),
    }
}

fn handle_of(id: Made) -> Handle {
    let mut handle = [9; 16];
    for (to, from) in handle.iter_mut().zip(id.0.to_be_bytes()) {
        *to = from;
    }
    Handle(handle)
}

fn greet(
    table: &mut Table,
    peer: &Mutex<Option<Peer>>,
    principal: u64,
    hello: &HelloArgs,
    at: Millis,
    far: &Far,
) -> Vec<u8> {
    let owner = KernelOwner(u128::from_be_bytes(hello.owner.0));
    let boot = Boot(hello.at.boot.0);
    let event = server::Event::Hello {
        owner,
        principal: Principal(principal),
        boot,
    };
    let reply = step(table, event, at);
    let held = if far.unlisted.load(Ordering::Acquire) {
        List::default()
    } else {
        held_of(table, owner)
    };
    let session = hello.session;
    let hello = match reply {
        Reply::Greeted { upto, .. } => Hello::Welcome {
            applied: position(boot, upto),
            held,
            instance: far.instance.load(Ordering::Acquire),
            mark: far
                .restarted
                .load(Ordering::Acquire)
                .then_some(wire::Seq(upto.0)),
        },
        Reply::Unknown { .. } => Hello::Unknown,
        Reply::NotYours => return refused(ACCESS),
        Reply::Flush { owner, upto } => {
            step(table, server::Event::SyncDone { owner, upto }, at);
            return refused(DELAY);
        }
        _ => return refused(DELAY),
    };
    *lock(peer) = Some(Peer {
        owner,
        boot,
        session,
    });
    put(Answer::Done(hello))
}

fn held_of(table: &Table, owner: KernelOwner) -> List<wire::GrantId, { wire::GRANTS }> {
    let grants = table.server.grants.iter().filter(|g| g.owner == owner);
    List::new(grants.map(|g| wire::GrantId(g.number.0)).collect()).unwrap_or_default()
}

/// The worker round a link.
struct Worker {
    origin: Instant,
    generation: AtomicU64,
    /// The byte its NFS session's id is made of.
    session: AtomicU8,
    /// Opens to hand over with the next grant given back.
    opens: Vec<u64>,
    adopted: Mutex<Vec<u64>>,
    /// No folder the server names is one known here.
    knows_nothing: AtomicBool,
    proceeds: AtomicUsize,
}

impl Host for Worker {
    fn session(&self) -> Option<SessionId> {
        Some(SessionId([self.session.load(Ordering::Acquire); 16]))
    }
    fn session_gone(&self, _old: SessionId) {}
    fn proceed(&self) {
        self.proceeds.fetch_add(1, Ordering::SeqCst);
    }
    fn clock(&self) -> Clock {
        Clock {
            now: now(self.origin),
            generation: self.generation.load(Ordering::Acquire),
        }
    }
    fn lent(&self, _: Handle, fileids: &[u64]) -> Option<Node> {
        let knows = !self.knows_nothing.load(Ordering::Acquire);
        knows.then(|| fileids.iter().map(|id| NodeId(*id)).collect())
    }
    fn askable(&self, _: Handle) -> bool {
        true
    }
    fn adoption(&self, _: GrantId) -> Adoption {
        let open = |id: &u64| LocalOpen {
            id: *id,
            file: File::Made(Made(*id)),
            access: 3,
        };
        Adoption {
            opens: self.opens.iter().map(open).collect(),
            locks: Vec::new(),
        }
    }
    fn place(&self, _: Position) -> io::Result<Placed> {
        Ok(Placed::Nowhere)
    }
    fn rehandled(&self, _: &Handle, _: &Handle) -> io::Result<()> {
        Ok(())
    }

    fn adopted(&self, _: GrantId, page: &Adopted) -> io::Result<()> {
        lock(&self.adopted).extend(page.opens.iter().map(|o| o.id));
        Ok(())
    }
}

/// One sandbox: its memory file, ring and link.
struct Sandbox {
    number: u128,
    memory: Disk,
    folder: PathBuf,
    owner: Arc<Owner>,
    worker: Arc<Worker>,
    link: Arc<Link>,
    wire: Arc<Wire>,
    running: Option<std::thread::JoinHandle<Ended>>,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.link.stop();
        if let Some(running) = self.running.take() {
            drop(running.join());
        }
        // A test's scratch: nothing depends on it going.
        drop(std::fs::remove_dir_all(&self.folder));
    }
}

fn scratch(name: &str, number: u128) -> io::Result<PathBuf> {
    let folder =
        std::env::temp_dir().join(format!("gnfs-link-{name}-{number}-{}", std::process::id()));
    std::fs::create_dir_all(&folder)?;
    Ok(folder)
}

fn memfd() -> io::Result<Disk> {
    let fd = rustix::fs::memfd_create("link", rustix::fs::MemfdFlags::CLOEXEC)?;
    rustix::fs::ftruncate(&fd, Kept::length(GEOMETRY))?;
    let memory = Disk::from(fd);
    Kept::create(Arc::new(memory.try_clone()?), GEOMETRY)?;
    Ok(memory)
}

impl Sandbox {
    /// "The one that slept", said now.
    fn same(&self) -> Woken {
        Woken::Same {
            at: self.link.host.clock().generation,
        }
    }

    fn over(
        far: &Arc<Far>,
        number: u128,
        principal: u64,
        memory: Disk,
        folder: PathBuf,
        generation: u64,
        boot: Boot,
    ) -> io::Result<Self> {
        let origin = far.origin;
        let kept = Kept::open(Arc::new(memory.try_clone()?), GEOMETRY)?;
        let ring = Ring::open(&folder, KernelOwner(number))?;
        let fresh = Holder::new(LEASE, Millis(500), 20_000, 200 << 20, boot);
        let clock = Clock {
            now: now(origin),
            generation: 0,
        };
        let owned = Owned::open(&kept, ring, fresh, clock)?;
        let owner = Arc::new(Owner::new(owned, Tree::open(&kept)?)?);
        let worker = Arc::new(Worker {
            origin,
            generation: AtomicU64::new(generation),
            session: AtomicU8::new(1),
            opens: vec![7],
            adopted: Mutex::new(Vec::new()),
            knows_nothing: AtomicBool::new(false),
            proceeds: AtomicUsize::new(0),
        });
        let identity = Identity {
            owner: OwnerId(number.to_be_bytes()),
            cred: Cred::default(),
        };
        let link = Arc::new(Link::new(owner.clone(), worker.clone(), identity));
        let wire = Arc::new(Wire {
            far: far.clone(),
            principal,
            heard: Arc::new(AtomicUsize::new(0)),
        });
        Ok(Self {
            number,
            memory,
            folder,
            owner,
            worker,
            link,
            wire,
            running: None,
        })
    }

    fn new(far: &Arc<Far>, name: &str, number: u128) -> io::Result<Self> {
        let folder = scratch(name, number)?;
        let principal = u64::try_from(number).unwrap_or(0);
        Self::over(far, number, principal, memfd()?, folder, 0, BOOT)
    }

    /// Have the link wait `first` for an answer. Before it is started.
    fn waits_first(&mut self, first: Duration) {
        self.link = Arc::new(Link::waiting(
            self.owner.clone(),
            self.worker.clone(),
            Identity {
                owner: OwnerId(self.number.to_be_bytes()),
                cred: Cred::default(),
            },
            first,
        ));
    }

    fn start(&mut self) {
        let (link, wire) = (self.link.clone(), self.wire.clone());
        self.running = Some(std::thread::spawn(move || link.run(wire)));
    }

    fn ask(&mut self, folder: u8) -> io::Result<()> {
        let mut handle = [0; 16];
        handle[0] = folder;
        self.link.ask(Handle(handle));
        until("a grant", || {
            // A request cut with its connection is not asked again by the
            // link: the worker asks when it next uses the folder.
            self.link.ask(Handle(handle));
            self.owner.holder(|h| !h.grants.is_empty())
        })
    }

    /// Write one byte to the file `name` of `folder`.
    fn write(&self, folder: u64, name: u64) -> io::Result<Said> {
        let asked = Call {
            id: CrossId(name),
            names: vec![vec![ROOT, NodeId(folder), NodeId(name)]],
            links: 1,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind: Kind::Change {
                bytes: 1,
                takes: Takes::Write { offset: 0, len: 1 },
                keeps: false,
            },
        };
        let draft = Draft {
            stamp: Stamp {
                mount: Mount(1),
                unique: name,
                node: NodeId(name),
                ..Stamp::default()
            },
            time: Default::default(),
            change: wire::Change::Write {
                file: Object::Created { id: Made(name) },
                offset: 0,
                data: Bytes(b"x"),
            },
        };
        let clock = self.worker.clock();
        self.owner
            .call(&mut self.owner.state(), asked, Some(draft), clock)
    }

    /// Write `count` files, waiting out what cannot be answered yet.
    fn writes(&self, folder: u64, count: u64) -> io::Result<()> {
        for name in 0..count {
            until("a write", || {
                matches!(self.write(folder, 100 + name), Ok(Said::Local))
            })?;
        }
        Ok(())
    }

    fn durable(&self, upto: u64) -> io::Result<()> {
        until("durable", || self.owner.progress().base.0 >= upto)
    }

    fn given_back(&self) -> io::Result<()> {
        until("given back", || self.owner.holder(|h| h.grants.is_empty()))
    }
}

fn until(what: &str, done: impl FnMut() -> bool) -> io::Result<()> {
    until_within(what, Duration::from_secs(60), done)
}

fn until_within(what: &str, most: Duration, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let deadline = Instant::now() + most;
    while !done() {
        if Instant::now() > deadline {
            return Err(io::Error::other(format!("never: {what}")));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

/// Another client is about to change the folder: it is taken back.
fn taken_back(far: &Far, folder: u64) -> io::Result<()> {
    let access = || server::Event::Access {
        who: KernelOwner(99),
        touched: vec![vec![ROOT, NodeId(folder)]],
        moves: false,
        arrives: false,
        stale: false,
    };
    until("the access", || far.step(access()) == Reply::Admit)
}

/// Grant, write, sync and give back, whatever happens to the connection.
fn whole_life(faults: Faults, name: &str) -> io::Result<usize> {
    let far = Far::new(faults);
    let mut a = Sandbox::new(&far, name, 1)?;
    a.start();
    a.ask(2)?;
    a.writes(2, 12)?;
    a.durable(12)?;
    taken_back(&far, 2)?;
    a.given_back()?;
    assert_eq!(far.ran(1), (1..=12).collect::<Vec<_>>(), "{name}");
    assert_eq!(*lock(&a.worker.adopted), [7], "{name}");
    assert!(lock(&far.table).server.grants.is_empty(), "{name}");
    Ok(far.requests.load(Ordering::SeqCst))
}

#[test]
fn a_cut_at_any_message_changes_nothing() -> io::Result<()> {
    let messages = whole_life(Faults::default(), "whole")?;
    for at in 0..messages {
        for ran in [false, true] {
            let faults = Faults {
                cut: Some((at, ran)),
                double: false,
                swallow: None,
                slow: None,
            };
            whole_life(faults, &format!("cut-{at}-{ran}"))?;
        }
    }
    Ok(())
}

/// One request of `procedure` is lost and the server answers all else: the
/// program goes on writing, so the connection is never silent. The call is
/// still noticed, by the calls answered past it, and asked again.
fn lost_on_the_way(procedure: u32, name: &str) -> io::Result<()> {
    let far = Far::new(Faults {
        swallow: Some(procedure),
        ..Faults::default()
    });
    let mut a = Sandbox::new(&far, name, 1)?;
    a.waits_first(FIRST_WAIT);
    a.start();
    a.ask(2)?;
    a.writes(2, 12)?;
    let mut next = 200;
    until("durable", || {
        // Slow enough that the log has room for as long as this waits.
        std::thread::sleep(Duration::from_millis(20));
        if matches!(a.write(2, next), Ok(Said::Local)) {
            next += 1;
        }
        a.owner.progress().base.0 >= 12
    })?;
    let ran = far.ran(1);
    assert_eq!(ran, (1..).take(ran.len()).collect::<Vec<_>>(), "{name}");
    Ok(())
}

#[test]
fn an_apply_lost_on_the_way_is_sent_again() -> io::Result<()> {
    lost_on_the_way(procedure::APPLY, "lost-apply")
}

#[test]
fn a_sync_lost_on_the_way_is_sent_again() -> io::Result<()> {
    lost_on_the_way(procedure::SYNC, "lost-sync")
}

/// Each try of the SYNC is answered after longer than the first wait: the next
/// waits longer, and no change is run a second time.
#[test]
fn a_server_slower_than_the_first_wait_is_waited_for() -> io::Result<()> {
    let far = Far::new(Faults {
        slow: Some((procedure::SYNC, FIRST_WAIT * 3 / 2)),
        ..Faults::default()
    });
    let mut a = Sandbox::new(&far, "slow", 1)?;
    a.waits_first(FIRST_WAIT);
    a.start();
    a.ask(2)?;
    a.writes(2, 12)?;
    until("durable", || a.owner.progress().base.0 >= 12)?;
    assert_eq!(far.ran(1), (1..=12).collect::<Vec<_>>());
    assert!(lock(&far.table).hellos >= 2, "it was never asked again");
    Ok(())
}

#[test]
fn a_doubled_message_changes_nothing() -> io::Result<()> {
    let faults = Faults {
        cut: None,
        double: true,
        swallow: None,
        slow: None,
    };
    whole_life(faults, "double").map(|_| ())
}

#[test]
fn take_back_with_twenty_thousand_unsent() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "full", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    a.writes(2, 20_000)?;
    a.link = Arc::new(Link::new(
        a.owner.clone(),
        a.worker.clone(),
        Identity {
            owner: OwnerId(1_u128.to_be_bytes()),
            cred: Cred::default(),
        },
    ));
    a.start();
    taken_back(&far, 2)?;
    a.given_back()?;
    assert_eq!(far.ran(1), (1..=20_000).collect::<Vec<_>>());
    Ok(())
}

/// Each renames into the folder the other holds: both give back and both go.
#[test]
fn two_holders_swap_a_folder() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "swap", 1)?;
    let mut b = Sandbox::new(&far, "swap", 2)?;
    a.start();
    b.start();
    a.ask(2)?;
    b.ask(3)?;
    a.writes(2, 1)?;
    b.writes(3, 1)?;
    let mut waiting = [true, true];
    until("both renames", || {
        for (i, (sandbox, from, to)) in [(&a, 2, 3), (&b, 3, 2)].into_iter().enumerate() {
            if !waiting.get(i).copied().unwrap_or_default() {
                continue;
            }
            let rename = Call {
                id: CrossId(from),
                names: vec![vec![ROOT, NodeId(from)], vec![ROOT, NodeId(to)]],
                links: 1,
                opened: None,
                write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
                kind: Kind::Outside,
            };
            let clock = sandbox.worker.clock();
            let Ok(Said::After { upto, id }) =
                sandbox
                    .owner
                    .call(&mut sandbox.owner.state(), rename, None, clock)
            else {
                continue;
            };
            let durable = until("its changes", || sandbox.owner.progress().base >= upto);
            let access = server::Event::Access {
                who: KernelOwner(sandbox.number),
                touched: vec![vec![ROOT, NodeId(from)], vec![ROOT, NodeId(to)]],
                moves: true,
                arrives: false,
                stale: false,
            };
            if durable.is_ok()
                && far.step(access) == Reply::Admit
                && let Some(w) = waiting.get_mut(i)
            {
                *w = false;
            }
            let owner = &sandbox.owner;
            drop(owner.event(Event::Crossed { id }, owner.clock()));
        }
        waiting == [false, false]
    })?;
    assert_eq!(far.ran(1), [1]);
    assert_eq!(far.ran(2), [1]);
    Ok(())
}

/// A loss of which the server has heard nothing, its grant still lent, and the
/// worker dies: the next one says HELLO under the id set aside, learns the
/// grant from the answer and gives it back.
/// Room for four writes, and twelve made: what the first four took is set
/// aside again once the server has them, so the folder is never given back.
#[test]
fn a_writer_past_one_grants_room_stays_lent() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.room.store(8, Ordering::Release);
    let mut a = Sandbox::new(&far, "past-room", 1)?;
    a.start();
    a.ask(2)?;
    a.writes(2, 12)?;
    a.durable(12)?;
    assert_eq!(
        a.owner.holder(|h| (h.given.other_room, h.grants.len())),
        (0, 1)
    );
    assert_eq!(far.ran(1), (1..=12).collect::<Vec<_>>());
    Ok(())
}

#[test]
fn a_successor_gives_back_the_grants_of_an_id_set_aside() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "owed", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    a.writes(2, 2)?;
    let clock = a.worker.clock();
    a.owner.event(Event::Failed, clock)?;
    assert!(a.owner.clear()?);
    assert_eq!(a.owner.spent()?, Some(KernelOwner(1)));
    assert_eq!(lock(&far.table).server.grants.len(), 1);
    let memory = a.memory.try_clone()?;
    let disk = std::mem::take(&mut a.folder);
    drop(a);
    let mut b = Sandbox::over(&far, 1, 1, memory, disk, 0, BOOT)?;
    b.link.renew();
    b.start();
    assert!(matches!(
        b.running.take().map(std::thread::JoinHandle::join),
        Some(Ok(Ended::NewOwner))
    ));
    assert!(lock(&far.table).server.grants.is_empty());
    Ok(())
}

/// The guest dies with changes logged and not sent, and boots again: a new
/// memory, the same disk. The new boot sends them all.
#[test]
fn what_an_earlier_boot_logged_is_sent_after_a_restart() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "restart", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    a.writes(2, 3)?;
    let disk = std::mem::take(&mut a.folder);
    drop(a);
    let mut b = Sandbox::over(&far, 1, 1, memfd()?, disk, 0, Boot(2))?;
    b.start();
    until("all three", || far.ran(1) == [1, 2, 3])
}

/// An unmount right after a boot, with nothing unsent: the server still holds
/// what the earlier boot was lent, which only the answer to HELLO tells.
#[test]
fn a_leave_before_hello_is_answered_gives_back_the_earlier_boots_grants() -> io::Result<()> {
    let far = Far::new(Faults {
        slow: Some((procedure::HELLO, Duration::from_millis(500))),
        ..Faults::default()
    });
    let held = || !lock(&far.table).server.grants.is_empty();
    let mut a = Sandbox::new(&far, "hellobye", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    assert!(held(), "the first boot was lent nothing");
    let disk = std::mem::take(&mut a.folder);
    drop(a);
    let mut b = Sandbox::over(&far, 1, 1, memfd()?, disk, 0, Boot(2))?;
    b.start();
    assert!(b.link.leave());
    assert!(!held(), "the earlier boot's grant is left to the lease");
    Ok(())
}

/// The names of the log cannot be kept, as on a full disk: no HELLO is said,
/// or a later mount could say the same boot number. Once they are, all goes on.
#[test]
fn no_hello_is_said_with_names_that_are_not_on_disk() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "unrecorded", 1)?;
    // Every write to it answers ENOSPC.
    let kept = a.folder.join("owner");
    std::os::unix::fs::symlink("/dev/full", &kept)?;
    a.start();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        a.wire.heard.load(Ordering::SeqCst),
        0,
        "the server was told a number that is not on disk"
    );
    std::fs::remove_file(&kept)?;
    a.ask(2)?;
    a.writes(2, 1)?;
    until("sent", || far.ran(1) == [1])
}

/// A sleep gives every grant back with nothing unsent; the one that slept
/// wakes and goes on.
#[test]
fn sleep_gives_everything_back_and_waking_goes_on() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "sleep", 1)?;
    a.start();
    a.ask(2)?;
    a.writes(2, 5)?;
    assert!(a.link.prepare_sleep(Duration::from_secs(30)));
    assert_eq!(far.ran(1), [1, 2, 3, 4, 5]);
    assert!(lock(&far.table).server.grants.is_empty());
    a.worker.generation.store(1, Ordering::Release);
    a.link.woke(a.same())?;
    a.ask(2)?;
    a.writes(2, 1)?;
    a.durable(6)?;
    assert_eq!(far.ran(1), [1, 2, 3, 4, 5, 6]);
    Ok(())
}

#[test]
fn a_grant_of_no_folder_known_here_is_given_back() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut sandbox = Sandbox::new(&far, "nowhere", 1)?;
    sandbox.worker.knows_nothing.store(true, Ordering::Release);
    sandbox.start();
    let mut handle = [0; 16];
    handle[0] = 2;
    sandbox.link.ask(Handle(handle));
    until("the grant goes back", || {
        sandbox
            .owner
            .holder(|h| h.seen.0 > 0 && h.grants.is_empty())
            && lock(&far.table).server.grants.is_empty()
    })
}

/// An idle holder keeps its lease by RENEW.
#[test]
fn an_idle_grant_is_renewed() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "renew", 1)?;
    a.start();
    a.ask(2)?;
    let first = a.owner.holder(|h| h.until);
    until("a later lease", || a.owner.holder(|h| h.until > first))
}

/// The handle of a create names it from the moment its reply is read, until
/// another instance of the server says it may not have survived.
#[test]
fn a_create_is_named_by_handle_once_its_reply_is_read() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let a = creating(&far, "made", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let made = create(&a, (2, root), 1, wire::New::File {})?;
    let had = handle_of(Made(made.0));
    until("a handle", || a.owner.state().named(made) == Some(had))?;
    assert_eq!(a.owner.progress().base, Position(0), "synced already");
    // The same instance again changes nothing; another one asks again.
    a.owner.met(1);
    assert_eq!(a.owner.state().named(made), Some(had));
    a.owner.met(2);
    assert_eq!(a.owner.state().named(made), None);
    assert_eq!(a.owner.state().unfound(), [made]);
    // Repeated after a crash, it is another object with another handle.
    let again = Handle([3; 16]);
    let mut replaced = Vec::new();
    a.owner.handles(&[(Made(made.0), again)], |old, new| {
        replaced.push((*old, *new));
        Ok(())
    })?;
    assert_eq!(replaced, [(had, again)]);
    assert_eq!(a.owner.state().named(made), Some(again));
    Ok(())
}

/// An entry names a create whose reply was not read by its id only inside the
/// window the server keeps it for; past that it waits.
#[test]
fn an_entry_past_the_window_waits_for_the_reply() -> io::Result<()> {
    let far = Far::new(Faults {
        swallow: Some(procedure::APPLY),
        ..Faults::default()
    });
    let a = creating(&far, "window", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let folder = create(&a, (2, root), 1, wire::New::Folder {})?;
    let change = wire::Change::Remove {
        parent: Object::Created { id: Made(folder.0) },
        name: Bytes(b"f"),
        directory: false,
        keep: None,
    };
    let inside = Position(1 + WINDOW);
    let past = Position(2 + WINDOW);
    assert_eq!(
        named::handles(&a.owner, &change, inside),
        Some([None, None])
    );
    assert_eq!(named::handles(&a.owner, &change, past), None);
    let had = handle_of(Made(folder.0));
    a.owner.handles(&[(Made(folder.0), had)], |_, _| Ok(()))?;
    assert_eq!(
        named::handles(&a.owner, &change, past),
        Some([Some(had), None])
    );
    // And is sent by it: past the window the server has forgotten the id.
    let handles = [Some(had), None];
    let sent = named::by_handle(change, &handles);
    assert!(
        matches!(
            sent,
            wire::Change::Remove { parent: Object::Held { handle }, .. } if handle.0 == had.0
        ),
        "sent naming the folder by its id"
    );
    Ok(())
}

/// A successor of the worker has read no reply: it asks where what its log
/// made is, and then names it by handle.
#[test]
fn a_successor_asks_where_what_its_log_made_is() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = creating(&far, "find", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let made = create(&a, (2, root), 1, wire::New::File {})?;
    let had = handle_of(Made(made.0));
    until("a handle", || a.owner.state().named(made) == Some(had))?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    let disk = std::mem::take(&mut a.folder);
    let memory = a.memory.try_clone()?;
    drop(a);
    let mut b = Sandbox::over(&far, 1, 1, memory, disk, 0, BOOT)?;
    assert_eq!(b.owner.state().named(made), None, "taken on its record");
    b.start();
    until("asked", || lock(&far.table).finds > 0)?;
    until("found", || b.owner.state().named(made) == Some(had))
}

/// FIND may miss a create the server ran. The holder takes no position past a
/// create it has no handle for (`ownership::holder::heard`), so the create is
/// sent again and that answer names it.
#[test]
fn a_create_find_misses_is_sent_again() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = creating(&far, "missed", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let made = create(&a, (2, root), 1, wire::New::File {})?;
    let had = handle_of(Made(made.0));
    until("a handle", || a.owner.state().named(made) == Some(had))?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    let disk = std::mem::take(&mut a.folder);
    let memory = a.memory.try_clone()?;
    drop(a);
    far.forgets.store(true, Ordering::Release);
    let mut b = Sandbox::over(&far, 1, 1, memory, disk, 0, BOOT)?;
    b.start();
    until("asked", || lock(&far.table).finds > 0)?;
    until("sent again", || b.owner.state().named(made) == Some(had))
}

/// A new boot has no node of what the old one made, and still sends entries
/// that name it: what FIND says of it is kept for them.
#[test]
fn a_new_boot_names_what_it_has_no_node_of() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = creating(&far, "orphan", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let made = create(&a, (2, root), 1, wire::New::Folder {})?;
    let had = handle_of(Made(made.0));
    until("a handle", || a.owner.state().named(made) == Some(had))?;
    let mut b = booted_again(&far, &mut a)?;
    drop(a);
    b.start();
    until("found", || b.owner.state().named(made) == Some(had))
}

/// A new boot is greeted past a create the server knows nothing it made of: no
/// reply is to come, so nothing waits for one.
#[test]
fn a_create_found_nowhere_and_not_sent_again_is_not_waited_for() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = creating(&far, "forgot", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let made = create(&a, (2, root), 1, wire::New::File {})?;
    until("a handle", || a.owner.state().named(made).is_some())?;
    let mut b = booted_again(&far, &mut a)?;
    drop(a);
    assert!(b.owner.state().awaits_handle(made));
    far.forgets.store(true, Ordering::Release);
    b.start();
    until("released", || !b.owner.state().awaits_handle(made))
}

/// A folder made and then named by its id in an entry not yet durable: its
/// create stays in the ring, so that a second worker of a new boot, whose
/// memory never had the handle, can still ask for it.
#[test]
fn a_create_named_by_id_stays_until_what_names_it_is_durable() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = creating(&far, "kept", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let folder = create(&a, (2, root), 1, wire::New::Folder {})?;
    let parent = Object::Created { id: Made(folder.0) };
    let file = create(&a, (2, parent), 2, wire::New::File {})?;
    let had = handle_of(Made(folder.0));
    until("handles", || {
        let state = a.owner.state();
        state.named(folder).is_some() && state.named(file).is_some()
    })?;
    until("applied", || a.owner.progress().applied == Position(2))?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    // The folder's create is durable, the create in it is not.
    let synced = Event::Synced { upto: Position(1) };
    a.owner.event(synced, a.worker.clock())?;
    assert_eq!(a.owner.first(), Some(Position(1)));
    let mut b = booted_again(&far, &mut a)?;
    drop(a);
    let disk = std::mem::take(&mut b.folder);
    let memory = b.memory.try_clone()?;
    drop(b);
    let mut c = Sandbox::over(&far, 1, 1, memory, disk, 0, Boot(2))?;
    c.start();
    until("found", || c.owner.state().named(folder) == Some(had))
}

/// The second worker of a new boot has a tree with the root and not the folder
/// an earlier boot logged in: it takes up the log all the same.
#[test]
fn a_second_worker_of_a_new_boot_shows_nothing_an_earlier_boot_logged() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = creating(&far, "unshown", 1, 2)?;
    let lent = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    create(&a, (2, lent), 1, wire::New::File {})?;
    let mut b = booted_again(&far, &mut a)?;
    drop(a);
    let attr = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    b.owner.state().tree.root(Handle([7; 16]), attr)?;
    let disk = std::mem::take(&mut b.folder);
    let memory = b.memory.try_clone()?;
    drop(b);
    Sandbox::over(&far, 1, 1, memory, disk, 0, Boot(2)).map(drop)
}

/// Stop the link of `a` and take its disk to a new boot, whose memory is new.
fn booted_again(far: &Arc<Far>, a: &mut Sandbox) -> io::Result<Sandbox> {
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    let disk = std::mem::take(&mut a.folder);
    Sandbox::over(far, 1, 1, memfd()?, disk, 0, Boot(2))
}

/// A change in a folder made before the mark, removed since and found nowhere,
/// ran before it went: looked at, the server would refuse the folder's id.
#[test]
fn a_change_of_what_is_gone_is_skipped_not_looked_at() -> io::Result<()> {
    let far = Far::new(Faults {
        swallow: Some(procedure::APPLY),
        ..Faults::default()
    });
    let a = creating(&far, "lost", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let folder = create(&a, (2, root), 1, wire::New::Folder {})?;
    let parent = Object::Created { id: Made(folder.0) };
    create(&a, (2, parent), 2, wire::New::File {})?;
    let gone = wire::Change::Remove {
        parent: root,
        name: Bytes(b"1"),
        directory: true,
        keep: None,
    };
    until("a remove", || logs(&a, 2, 3, folder, gone))?;
    let mut recovering = Recovering::new(&a.owner, Some(wire::Seq(1)))?;
    let redoing = loop {
        match recovering.step(&a.owner)? {
            Step::Ask(items) => {
                recovering.found(&vec![None; items.len()])?;
            }
            Step::Done(Some(redoing)) => break redoing,
            _ => return Err(io::Error::other("no repeat")),
        }
    };
    let entry = a.owner.entry(Position(2))?;
    let entry = entry.ok_or_else(|| io::Error::other("no entry"))?;
    let redo = redoing.redo(Position(2), &entry.change()?.1);
    assert_eq!(redo, wire::Redo::Skip {});
    Ok(())
}

/// What a server that read the log from its disk is sent: the holder's own
/// history, asked for folder first, decides each change from the mark.
#[test]
fn a_repeat_is_decided_from_the_holders_own_log() -> io::Result<()> {
    let far = Far::new(Faults {
        swallow: Some(procedure::APPLY),
        ..Faults::default()
    });
    let a = creating(&far, "redo", 1, 2)?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let folder = create(&a, (2, root), 1, wire::New::Folder {})?;
    let parent = Object::Created { id: Made(folder.0) };
    create(&a, (2, parent), 2, wire::New::File {})?;
    let mut recovering = Recovering::new(&a.owner, Some(wire::Seq(1)))?;
    let Step::Ask(items) = recovering.step(&a.owner)? else {
        return Err(io::Error::other("nothing was asked"));
    };
    let places: Vec<_> = items
        .iter()
        .map(|item| item.sought().map(|s| s.places.to_vec()))
        .collect::<io::Result<_>>()?;
    assert_eq!(
        places,
        [
            vec![wire::Place::In {
                folder: Bytes(&[1; 16]),
                name: Bytes(b"1"),
            }],
            vec![wire::Place::Under {
                item: 0,
                name: Bytes(b"2"),
            }],
        ]
    );
    assert!(recovering.found(&[None, None])?.is_empty());
    let Step::Done(Some(redoing)) = recovering.step(&a.owner)? else {
        return Err(io::Error::other("no repeat"));
    };
    let decided = |at: u64| -> io::Result<String> {
        let entry = a.owner.entry(Position(at))?;
        let entry = entry.ok_or_else(|| io::Error::other("no entry"))?;
        let redo = redoing.redo(Position(at), &entry.change()?.1);
        Ok(format!("{redo:?}"))
    };
    assert_eq!(decided(1)?, format!("{:?}", wire::Redo::Skip {}));
    let check = wire::Redo::Check {
        from: None,
        to: None,
    };
    assert_eq!(decided(2)?, format!("{check:?}"));
    Ok(())
}

/// Log the create of `name` in the folder `parent` names, under the grant of
/// `lent`, as made here.
fn create(
    a: &Sandbox,
    (lent, parent): (u64, Object<'_>),
    name: u64,
    new: wire::New<'_>,
) -> io::Result<NodeId> {
    let mut made = ROOT;
    until("a create", || {
        made = a.owner.state().next_made();
        let text = name.to_string();
        let change = wire::Change::Create {
            parent,
            name: Bytes(text.as_bytes()),
            id: Made(made.0),
            new,
            mode: 0o700,
            uid: 0,
            gid: 0,
        };
        logs(a, lent, name, made, change)
    })?;
    Ok(made)
}

/// Log `change` of the object `node` under the grant of `lent`: whether it was
/// answered here.
fn logs(a: &Sandbox, lent: u64, name: u64, node: NodeId, change: wire::Change<'_>) -> bool {
    matches!(asks(a, lent, name, node, change), Ok(Said::Local))
}

/// What a change of the object `node` under the grant of `lent` is answered.
fn asks(
    a: &Sandbox,
    lent: u64,
    name: u64,
    node: NodeId,
    change: wire::Change<'_>,
) -> io::Result<Said> {
    let asked = Call {
        id: CrossId(name),
        names: vec![vec![ROOT, NodeId(lent), node]],
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind: Kind::Change {
            bytes: 0,
            takes: change.takes(),
            keeps: false,
        },
    };
    let draft = Draft {
        stamp: Stamp {
            mount: Mount(1),
            unique: name,
            node,
            ..Stamp::default()
        },
        time: Default::default(),
        change,
    };
    let clock = a.worker.clock();
    a.owner
        .call(&mut a.owner.state(), asked, Some(draft), clock)
}

/// A mount lent a folder of its own, ready to create.
fn creating(far: &Arc<Far>, name: &str, number: u128, folder: u8) -> io::Result<Sandbox> {
    let mut a = Sandbox::new(far, name, number)?;
    a.owner
        .state()
        .tree
        .root(Handle([1; 16]), Default::default())?;
    a.start();
    a.ask(folder)?;
    Ok(a)
}

/// A copy of the memory and the ring, restored elsewhere with changes unsent.
/// Until it is told what it is it sends nothing; told, its link ends.
#[test]
fn a_copy_writes_nothing() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "copy", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    drop(a.running.take().map(std::thread::JoinHandle::join));
    a.writes(2, 3)?;
    let bytes = memory_of(&a)?;
    let copy_memory = memfd()?;
    std::os::unix::fs::FileExt::write_all_at(&copy_memory, &bytes, 0)?;
    let folder = scratch("copied", 1)?;
    copy_folder(&a.folder, &folder)?;
    // The copy's platform has moved the generation on.
    let mut copy = Sandbox::over(&far, 1, 77, copy_memory, folder, 1, BOOT)?;
    copy.start();
    until("the copy's sender has had a turn", || {
        lock(&copy.link.talk).turns > 0
    })?;
    // Nothing was composed, so nothing was written.
    assert_eq!(lock(&copy.link.talk).calls(), 0);
    assert_eq!(copy.wire.heard.load(Ordering::SeqCst), 0);
    copy.link.woke(Woken::Copy)?;
    let ended = copy.running.take().map(std::thread::JoinHandle::join);
    assert!(matches!(ended, Some(Ok(Ended::NewOwner))));
    assert_eq!(copy.wire.heard.load(Ordering::SeqCst), 0);
    assert_eq!(far.ran(1), Vec::<u64>::new());

    // One nobody told anything, under another principal: it is refused.
    let folder = scratch("cold", 1)?;
    copy_folder(&a.folder, &folder)?;
    let cold_memory = memfd()?;
    std::os::unix::fs::FileExt::write_all_at(&cold_memory, &bytes, 0)?;
    let mut cold = Sandbox::over(&far, 1, 78, cold_memory, folder, 0, BOOT)?;
    cold.start();
    let ended = cold.running.take().map(std::thread::JoinHandle::join);
    assert!(matches!(ended, Some(Ok(Ended::NewOwner))));
    assert_eq!(far.ran(1), Vec::<u64>::new());
    Ok(())
}

/// Every byte of the memory file of `a`.
fn memory_of(a: &Sandbox) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut memory = a.memory.try_clone()?;
    io::Seek::rewind(&mut memory)?;
    memory.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// A snapshot with two changes unsent. The original runs on, sends three more
/// and dies. The copy is told it is the one that slept, makes five changes of
/// its own, the second a create if `creates`, and calls fsync: whatever it
/// calls safe has run at the server.
fn restored_behind_the_server(name: &str, creates: bool) -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = creating(&far, name, 1, 2)?;
    a.link.stop();
    drop(a.running.take().map(std::thread::JoinHandle::join));
    a.writes(2, 2)?;
    let memory = memfd()?;
    std::os::unix::fs::FileExt::write_all_at(&memory, &memory_of(&a)?, 0)?;
    let folder = scratch(&format!("{name}-restored"), 1)?;
    copy_folder(&a.folder, &folder)?;

    a.waits_first(talk::SILENCE);
    a.start();
    for file in 102..105 {
        until("a write of the original", || {
            matches!(a.write(2, file), Ok(Said::Local))
        })?;
    }
    a.durable(5)?;
    assert_eq!(far.ran(1), [1, 2, 3, 4, 5]);
    a.link.stop();
    drop(a.running.take().map(std::thread::JoinHandle::join));

    let mut copy = Sandbox::over(&far, 1, 1, memory, folder, 1, BOOT)?;
    copy.link.woke(copy.same())?;
    copy.start();
    let mut answered = Vec::new();
    for file in 200..205 {
        let create = creates && file == 201;
        let (id, local) = answered_here(&copy, file, create)?;
        if local {
            answered.push(id);
        }
    }
    let end = copy.owner.holder(log_end);
    copy.owner
        .event(Event::Wanted { upto: end }, copy.worker.clock())?;
    let mut fsync = Saved::NotYet;
    until("the fsync returns", || {
        fsync = copy.owner.holder(|h| saved(h, end));
        fsync != Saved::NotYet
    })?;
    if fsync == Saved::Yes {
        let wrote = lock(&far.table).wrote.clone();
        let missing: Vec<_> = answered.iter().filter(|id| !wrote.contains(id)).collect();
        assert!(
            missing.is_empty(),
            "fsync said yes, and these never ran: {missing:?}"
        );
    }
    // The server is ahead of it: it is a copy, whatever it was told.
    assert!(copy.owner.holder(|h| h.lost), "the copy kept the id");
    let ended = copy.running.take().map(std::thread::JoinHandle::join);
    assert!(matches!(ended, Some(Ok(Ended::NewOwner))));
    assert_eq!(far.ran(1), [1, 2, 3, 4, 5]);
    Ok(())
}

/// Make the change of `file`, once it is answered: the id of what it changed,
/// and whether here. `false`: it is the server's to make.
fn answered_here(a: &Sandbox, file: u64, create: bool) -> io::Result<(u64, bool)> {
    let mut said = (file, false);
    until("an answer", || {
        let answer = if create {
            let id = a.owner.state().next_made();
            let text = file.to_string();
            let change = wire::Change::Create {
                parent: Object::Held {
                    handle: Bytes(&[1; 16]),
                },
                name: Bytes(text.as_bytes()),
                id: Made(id.0),
                new: wire::New::File {},
                mode: 0o700,
                uid: 0,
                gid: 0,
            };
            said.0 = id.0;
            asks(a, 2, file, id, change)
        } else {
            a.write(2, file)
        };
        said.1 = matches!(answer, Ok(Said::Local));
        said.1 || matches!(answer, Ok(Said::Server))
    })?;
    Ok(said)
}

#[test]
fn a_restore_the_original_ran_past_is_a_copy_whatever_it_is_told() -> io::Result<()> {
    restored_behind_the_server("outrun", false)
}

#[test]
fn a_restore_the_original_ran_past_creates_nothing_under_the_old_id() -> io::Result<()> {
    restored_behind_the_server("outrun-create", true)
}

/// An original with two changes unsent, and a copy of it at the same address
/// that has been told so and has lost them.
fn copied_at_one_address(far: &Arc<Far>, name: &str) -> io::Result<(Sandbox, Sandbox)> {
    let mut a = Sandbox::new(far, name, 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    drop(a.running.take().map(std::thread::JoinHandle::join));
    a.writes(2, 2)?;
    let memory = memfd()?;
    std::os::unix::fs::FileExt::write_all_at(&memory, &memory_of(&a)?, 0)?;
    let folder = scratch(&format!("{name}-copy"), 1)?;
    copy_folder(&a.folder, &folder)?;
    let mut copy = Sandbox::over(far, 1, 1, memory, folder, 1, BOOT)?;
    copy.link.woke(Woken::Copy)?;
    copy.start();
    let ended = copy.running.take().map(std::thread::JoinHandle::join);
    assert!(matches!(ended, Some(Ok(Ended::NewOwner))));
    assert!(copy.owner.holder(|h| h.lost));
    // The original runs on, connected again.
    a.waits_first(talk::SILENCE);
    a.start();
    let hellos = lock(&far.table).hellos;
    until("the original is back", || lock(&far.table).hellos > hellos)?;
    Ok((a, copy))
}

/// Another process over the memory and the folder of `copy`, as after an
/// upgrade, which borrows as a mount does (`Mount::lend`): an id set aside is
/// said first. Runs until that link is over.
fn next_process(far: &Arc<Far>, mut copy: Sandbox) -> io::Result<Sandbox> {
    let folder = std::mem::take(&mut copy.folder);
    let memory = copy.memory.try_clone()?;
    drop(copy);
    let owner = crate::ring::identity(&folder, KernelOwner(1))?;
    let mut next = Sandbox::over(far, owner.0, 1, memory, folder, 1, BOOT)?;
    if let Some(spent) = next.owner.spent()? {
        next.number = spent.0;
        next.waits_first(talk::SILENCE);
        next.link.renew();
    }
    next.start();
    until("the next process's link is over", || {
        next.running.as_ref().is_some_and(|r| r.is_finished())
    })?;
    let ended = next.running.take().map(std::thread::JoinHandle::join);
    assert!(matches!(ended, Some(Ok(Ended::NewOwner))), "{ended:?}");
    Ok(next)
}

/// The grants the server has of the original.
fn originals(far: &Far) -> usize {
    let table = lock(&far.table);
    let of = table.server.grants.iter();
    of.filter(|g| g.owner == KernelOwner(1)).count()
}

/// A copy sets its lost log aside, and its client is then restarted: the id it
/// lost under is the original's, and nothing of it is given back.
#[test]
fn a_restarted_copy_gives_back_nothing_of_the_originals() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let (a, copy) = copied_at_one_address(&far, "disown")?;
    assert!(copy.owner.clear()?);
    // It reads its folder again, and has a link under an id of its own.
    let folder = copy.folder.clone();
    let owner = copy.owner.id();
    assert_ne!(owner, KernelOwner(1));
    let spent = copy.owner.spent()?;
    if let Some(spent) = spent {
        let mut again = copy;
        again.number = spent.0;
        again.waits_first(talk::SILENCE);
        again.link.renew();
        again.start();
        until("its link is over", || {
            again.running.as_ref().is_some_and(|r| r.is_finished())
        })?;
        let ended = again.running.take().map(std::thread::JoinHandle::join);
        assert!(matches!(ended, Some(Ok(Ended::NewOwner))), "{ended:?}");
        assert_eq!(originals(&far), 1, "the original's folder was given back");
    }
    assert_eq!(spent, None, "{}", folder.display());
    assert_eq!(originals(&far), 1);
    drop(a);
    Ok(())
}

/// A copy's client dies while a program still has a lost file open, so that
/// the id on its disk is still the original's: the next one says nothing under
/// it.
#[test]
fn a_copy_restarted_while_lost_says_nothing_as_the_original() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let (a, copy) = copied_at_one_address(&far, "lost-disown")?;
    let next = next_process(&far, copy)?;
    assert_eq!(originals(&far), 1, "the original's folder was given back");
    assert_eq!(next.wire.heard.load(Ordering::SeqCst), 0);
    drop(a);
    Ok(())
}

/// A VMClock page at `path` whose counter reads `generation`.
fn vmclock_page(path: &Path, generation: u64) -> io::Result<()> {
    let mut page = vec![0; crate::platform::PAGE];
    for (at, bytes) in [
        (0, 0x4b4c_4356_u32.to_le_bytes().to_vec()),
        (8, 1_u16.to_le_bytes().to_vec()),
        (24, (1_u64 << 8).to_le_bytes().to_vec()),
        (104, generation.to_le_bytes().to_vec()),
    ] {
        let to = page.iter_mut().skip(at);
        to.zip(bytes).for_each(|(to, from)| *to = from);
    }
    std::fs::write(path, page)
}

/// "The one that slept" is said at the first restore, and a copy is taken
/// before the word is: at the second restore's counter it is no word.
#[test]
fn a_word_said_about_an_earlier_restore_is_not_taken() -> io::Result<()> {
    use crate::platform::{Counter, Platform, VmClock, Word};
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "inherit", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    drop(a.running.take().map(std::thread::JoinHandle::join));
    a.writes(2, 2)?;
    let memory = memfd()?;
    std::os::unix::fs::FileExt::write_all_at(&memory, &memory_of(&a)?, 0)?;
    let folder = scratch("inherit-copy", 1)?;
    copy_folder(&a.folder, &folder)?;
    let mut copy = Sandbox::over(&far, 1, 77, memory, folder, 2, BOOT)?;
    copy.start();
    until("the copy's sender has had a turn", || {
        lock(&copy.link.talk).turns > 0
    })?;

    let page = copy.folder.join("vmclock");
    vmclock_page(&page, 1)?;
    let words = Disk::from(rustix::fs::memfd_create(
        "words",
        rustix::fs::MemfdFlags::CLOEXEC,
    )?);
    words.set_len(crate::platform::PAGE as u64)?;
    let platform = Platform::open(&words, 0, Counter::Page(VmClock::open(&page)?))?;
    let link = Arc::clone(&copy.link);
    let (_over, end) = {
        let (over, told) = std::sync::mpsc::channel();
        (told, crate::pool::End::new(move |why| drop(over.send(why))))
    };
    platform.listen(
        &end,
        || true,
        move |word| match word {
            Word::Woke(word) => link.woke(word).is_ok(),
            Word::Sleep(_) => false,
        },
    )?;
    assert!(platform.woke(false).is_err(), "the copy took the word");
    assert_eq!(copy.owner.holder(|h| h.generation), 0);
    assert_eq!(copy.wire.heard.load(Ordering::SeqCst), 0);
    // Its own word is taken.
    platform.woke(true)?;
    let ended = copy.running.take().map(std::thread::JoinHandle::join);
    assert!(matches!(ended, Some(Ok(Ended::NewOwner))));
    Ok(())
}

fn copy_folder(from: &Path, to: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        std::fs::copy(entry.path(), to.join(entry.file_name()))?;
    }
    Ok(())
}

/// The kernel takes a grant back inside a call, with no event: the sender is
/// woken, or it sleeps out its wait before it starts to give the grant back.
#[test]
fn a_call_that_takes_a_grant_back_wakes_the_sender() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "woken", 1)?;
    a.start();
    a.ask(2)?;
    a.link.stop();
    if let Some(running) = a.running.take() {
        assert!(matches!(running.join(), Ok(Ended::Stopped)));
    }
    let before = a.owner.changes();
    let outside = Call {
        id: CrossId(9),
        names: vec![vec![ROOT, NodeId(2), NodeId(9)]],
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind: Kind::Outside,
    };
    let clock = a.worker.clock();
    let answer = a.owner.call(&mut a.owner.state(), outside, None, clock)?;
    assert_eq!(answer, Said::Wait);
    assert!(a.owner.changes() > before, "nobody was woken");
    Ok(())
}

#[test]
fn a_proceed_is_passed_on() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let a = Sandbox::new(&far, "proceed", 1)?;
    let mut call = Output::default();
    // xid, CALL, RPC version, program, version, procedure; no credential.
    call.words(&[
        1,
        0,
        2,
        wire::PROGRAM,
        wire::VERSION,
        procedure::PROCEED,
        0,
        0,
        0,
        0,
    ]);
    let args = wire::Proceed { handle: Bytes(b"") };
    args.encode(&mut call)
        .map_err(|why| io::Error::other(format!("{why:?}")))?;
    lock(&a.link.talk).received(&a.owner, a.worker.as_ref(), &call.0)?;
    assert_eq!(a.worker.proceeds.load(Ordering::SeqCst), 1);
    Ok(())
}

/// A second mount in the same boot, with changes applied and not durable: it
/// takes them for durable only once they are, so a server that restarts then
/// still has them.
#[test]
fn a_second_mount_in_one_boot_takes_nothing_for_durable_that_is_not() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.no_sync.store(true, Ordering::Release);
    let mut a = Sandbox::new(&far, "remount", 1)?;
    a.start();
    a.ask(2)?;
    a.writes(2, 3)?;
    until("applied", || far.ran(1) == [1, 2, 3])?;
    a.link.stop();
    drop(a.running.take().map(std::thread::JoinHandle::join));
    // The numbers the workers of the two mounts take.
    let numbers = scratch("remount-numbers", 1)?;
    let id = numbers.join("boot-id");
    std::fs::write(&id, "one")?;
    assert_eq!(Booted::of(&numbers, &id, Mount(1), None)?.number, BOOT);
    let second = Booted::of(&numbers, &id, Mount(2), None)?.number;
    std::fs::remove_dir_all(&numbers)?;
    let disk = std::mem::take(&mut a.folder);
    drop(a);
    let mut b = Sandbox::over(&far, 1, 1, memfd()?, disk, 0, second)?;
    b.start();
    until("greeted", || b.owner.holder(|h| !h.rejoining))?;
    let durable = lock(&far.table)
        .server
        .logs
        .first()
        .map(|log| log.durable.0);
    let dropped = b.owner.progress().base.0;
    assert!(
        durable >= Some(dropped),
        "the server has {durable:?} on disk and the holder dropped up to {dropped}"
    );
    Ok(())
}

/// RENEW names a grant that is gone: the lease does not run longer by it, so
/// nothing is answered alone before what is gone has been dropped.
#[test]
fn a_renewal_that_names_a_grant_gone_renews_nothing() -> io::Result<()> {
    let far = Far::new(Faults::default());
    far.name_gone_on_renew.store(true, Ordering::Release);
    let mut a = Sandbox::new(&far, "gone", 1)?;
    a.start();
    a.ask(2)?;
    let had = a.owner.holder(|h| h.until);
    // The second is sent only after the first is answered.
    until("two renewals", || far.renews.load(Ordering::SeqCst) >= 2)?;
    assert!(a.owner.holder(|h| h.until) <= had, "renewed by a refusal");
    Ok(())
}

/// The mount has a new NFS client while the link's connection is up: the link
/// says HELLO with it, and folders are lent again.
#[test]
fn a_new_nfs_client_is_lent_folders_again() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "anew", 1)?;
    a.start();
    a.ask(2)?;
    a.worker.session.store(2, Ordering::Release);
    let mut handle = [0; 16];
    handle[0] = 3;
    until("a second grant", || {
        a.link.ask(Handle(handle));
        a.owner.holder(|h| h.grants.len() == 2)
    })
}

/// The answer to HELLO lists one grant fewer than the holder has: that one is
/// gone, and the holder drops it at once.
#[test]
fn a_grant_the_answer_to_hello_does_not_list_is_dropped() -> io::Result<()> {
    let far = Far::new(Faults::default());
    let mut a = Sandbox::new(&far, "unlisted", 1)?;
    a.start();
    a.ask(2)?;
    let had: Vec<GrantId> = a
        .owner
        .holder(|h| h.grants.iter().map(|g| g.number).collect());
    far.unlisted.store(true, Ordering::Release);
    a.worker.session.store(2, Ordering::Release);
    until("the grant is dropped", || {
        a.owner
            .holder(|h| h.grants.iter().all(|g| !had.contains(&g.number)))
    })
}
