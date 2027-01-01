//! The mounted folder: each request of the guest kernel, put to the holder's
//! kernel and then answered by the server.
mod attr;
mod caller;
mod files;
mod killed;
mod later;
mod measure;
mod names;
mod own;
mod pages;
mod replay;
mod rule;
mod waits;
mod worker;

pub use crate::platform::{Platform, Snapshots, VMCLOCK};
pub use worker::{BOOT_ID, FUSE, Failed, Settings, attach, platform};
#[cfg(feature = "fixture")]
pub use worker::{serve, unmounted};
pub(crate) use worker::{spec_at, work};

use caller::Caller;

use crate::{
    cache,
    fuse::{self, Call, Device, Header, LockKind, Notifier, On, Request, reply},
    log,
    metrics::{At, Given, Op, Side},
    nfs::{self, Client, Cred, OpenId, Unique},
    owner::Owner,
    pool::{End, Lane},
    probe::{self, Point},
    ring,
    sync::lock,
    tree::{self, Handle, ROOT},
    wait,
};
use glidenfs_kernels::ownership::{GrantId, NodeId, holder::WriteBack};
use glidenfs_wire::attr::Attr;
use rustix::io::Errno;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// The first pause before a call refused for now is made again.
const PAUSE: Duration = Duration::from_millis(10);
/// And the longest.
const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// What a request is answered with.
#[derive(Debug)]
enum Reply {
    Data(Vec<u8>),
    Fail(Errno),
    /// An error the server decided, passed on.
    Said(Errno),
    /// EIO for a call nobody can say the outcome of.
    Unknown,
    /// EIO for a call given up on a server that does not answer: of a change,
    /// nobody can say whether it was made.
    Unanswered,
    /// The kernel expects nothing.
    Nothing,
}

/// How far a request got.
#[derive(Debug)]
enum Step {
    /// It is over.
    Done(Reply),
    /// The process is to end: the call waits for the next one.
    Leave,
    /// It waits for an event of the server; `seen` is [`Owner`]'s count of them
    /// when it was told to, and `on` what it waits for, for an operator.
    Park { seen: u64, on: On },
    /// The server says not now: make it again after a pause.
    Again,
    /// A change of the same file, of a killed program, is still under way:
    /// made now, this one could be undone by it. Again after a pause.
    Held,
    /// The writes of `node` have to be answered, or the kernel to forget its
    /// pages, first; `grown` moves its length up. The call is made again after.
    Pages {
        node: NodeId,
        /// The bytes whose pages the kernel drops.
        range: (u64, u64),
        grown: Option<pages::Last>,
        then: rule::Forgotten,
        drop_pages: bool,
    },
}

impl Step {
    fn fail(error: Errno) -> Self {
        Self::Done(Reply::Fail(error))
    }

    /// A record or the ring could not be read or written. Never ENOSPC: that
    /// is the volume's to say, and a full disk of the guest is met in the
    /// holder.
    fn io(error: &io::Error) -> Self {
        log(format_args!("what is kept: {error}"));
        let refused = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<tree::Error>());
        Self::fail(match refused {
            Some(tree::Error::Full) => Errno::NFILE,
            Some(tree::Error::Unknown) => Errno::STALE,
            Some(tree::Error::Io(_)) | None => Errno::IO,
        })
    }
}

impl From<tree::Error> for Step {
    fn from(error: tree::Error) -> Self {
        Self::io(&error.into())
    }
}

impl From<nfs::Error> for Step {
    fn from(error: nfs::Error) -> Self {
        match error {
            nfs::Error::Later | nfs::Error::NotRun => Self::Again,
            error => {
                if !matches!(error, nfs::Error::Status { .. }) {
                    log(format_args!("the server: {error}"));
                }
                let errno = attr::error(&error);
                match error {
                    nfs::Error::Indeterminate => Self::Done(Reply::Unknown),
                    nfs::Error::Unreachable(_) => Self::Done(Reply::Unanswered),
                    nfs::Error::Status { .. } => Self::Done(Reply::Said(errno)),
                    _ => Self::fail(errno),
                }
            }
        }
    }
}

impl From<io::Error> for Step {
    fn from(error: io::Error) -> Self {
        Self::io(&error)
    }
}

/// What a step of a handler comes to: the reply, or why there is none yet.
type Handled = Result<Reply, Step>;

/// One request on its way: who asks, what of, and the calls that must not run
/// twice, whose slots are held until the reply is sent.
struct Asked<'c, 'r> {
    node: NodeId,
    unique: u64,
    caller: Caller,
    request: &'r Request,
    once: nfs::Request<'c>,
    /// Who answers it, for an operator.
    at: At,
}

fn waiter(request: &Request) -> nfs::Waiter {
    let header = request.header();
    nfs::Waiter {
        unique: header.unique,
        opcode: header.opcode,
        node: header.nodeid,
        pid: header.pid,
        interrupted: request.interruption(),
    }
}

/// An open the server has for this mount.
#[derive(Clone, Copy, Debug)]
struct Served {
    node: NodeId,
    /// A call through it made a grant be given back: no folder above its file
    /// is asked for while it is open. Memory only: a successor finds out again.
    gave_back: bool,
    /// The grant under which the guest kernel last dropped the file's pages
    /// for a lock taken here. Memory only: a successor drops them again.
    dropped_under: Option<GrantId>,
}

impl Served {
    fn of(node: NodeId) -> Self {
        Self {
            node,
            gave_back: false,
            dropped_under: None,
        }
    }
}

/// One mounted export.
pub struct Mount {
    client: Arc<Client>,
    owner: Arc<Owner>,
    /// This mount's name, which its entries in the ring carry.
    mount: ring::Mount,
    notes: Mutex<HashMap<u64, rule::Note>>,
    /// The process is to end: no more `O_APPEND` writes are sent.
    ending: AtomicBool,
    /// Those sent and not yet answered, which no successor can make again.
    appends: AtomicUsize,
    /// Each RELEASE not yet answered: its number and its file.
    releases: Mutex<BTreeMap<u64, NodeId>>,
    /// Who holds and who waits for the programs' locks ([`waits`]).
    programs: Mutex<waits::Programs>,
    /// Each open the server has, by its file handle.
    opens: Mutex<HashMap<u64, Served>>,
    /// The verifier of each folder that is being listed.
    listings: Mutex<HashMap<NodeId, [u8; 8]>>,
    later: OnceLock<later::Later>,
    pages: OnceLock<pages::Pages>,
    link: Mutex<Option<Arc<crate::link::Link>>>,
    /// The session is being made for the link.
    making: AtomicBool,
    /// The file that is being looked up for the link.
    looking: Mutex<Option<own::Looking>>,
    /// The platform's word, whether a folder may be borrowed at all, and the
    /// folder a copy keeps its new name in.
    platform: OnceLock<(Platform, bool, PathBuf)>,
    /// The calls not yet answered, to be counted.
    calls: OnceLock<fuse::Calls>,
    /// What an open's owner held before a lock call of it, to be restored if
    /// the lock is given to a killed program. By `unique`.
    had: Mutex<HashMap<u64, Vec<nfs::Range>>>,
    /// Held, one for each folder, while its names are learnt.
    filling: Mutex<HashMap<NodeId, Arc<Mutex<()>>>>,
    /// When folders were last asked for.
    asked: Mutex<own::Asks>,
}

impl Mount {
    /// Serve `owner`'s nodes from `client`'s export. [`Mount::find_root`] says
    /// which folder of it, before the first request.
    pub(crate) fn new(
        client: Arc<Client>,
        owner: Arc<Owner>,
        mount: ring::Mount,
        notifier: Notifier,
        device: &Arc<Device>,
        end: &Arc<End>,
    ) -> io::Result<Arc<Self>> {
        client.follow_losses(owner.losses());
        owner.follow(Arc::clone(&client));
        let opens = client.opens();
        let locals = client.locals();
        // Which places its grants have taken is counted again from the opens
        // kept: a worker may have died between an open and its count.
        let held = locals.iter().map(|open| open.grant).collect();
        let event = glidenfs_kernels::ownership::holder::Event::Opens { held };
        owner.event(event, owner.clock())?;
        let mount = Arc::new(Self {
            client,
            owner,
            mount,
            notes: Mutex::default(),
            ending: AtomicBool::new(false),
            appends: AtomicUsize::new(0),
            releases: Mutex::default(),
            programs: Mutex::default(),
            opens: Mutex::default(),
            listings: Mutex::default(),
            later: OnceLock::new(),
            pages: OnceLock::new(),
            link: Mutex::default(),
            making: AtomicBool::new(false),
            looking: Mutex::default(),
            platform: OnceLock::new(),
            calls: OnceLock::new(),
            had: Mutex::default(),
            filling: Mutex::default(),
            asked: Mutex::default(),
        });
        {
            let mut state = mount.owner.state();
            // The tree's count of opens is memory: say again what is kept. One
            // whose create was never logged has no node, and runs again.
            for open in locals {
                let node = open.node;
                if state.tree.attr(node).is_some() {
                    state.tree.opened(node, open.id.0)?;
                }
            }
            let mut known = lock(&mount.opens);
            for (id, held) in opens {
                let held: [u8; 16] = held.try_into().map_err(|_| {
                    let why = "a kept handle of the wrong length";
                    io::Error::new(io::ErrorKind::InvalidData, why)
                })?;
                let handle = Handle(held);
                if let Some(node) = state.tree.of_handle(handle) {
                    known.insert(id.0, Served::of(node));
                }
            }
        }
        let notifier = Arc::new(notifier);
        let notices = mount.owner.notices();
        let listings = Arc::clone(&notifier);
        // Weak: the notices keep the bell.
        let (lane, waiting) = (Lane::new(1, end)?, Arc::downgrade(&notices));
        notices.ring(move || {
            let (waiting, listings) = (waiting.clone(), Arc::clone(&listings));
            lane.run(move || {
                while let Some(node) = waiting.upgrade().and_then(|notices| notices.take()) {
                    if let Err(e) = listings.inode(node.0) {
                        log(format_args!("the kernel kept a listing of {}: {e}", node.0));
                    }
                }
            });
        });
        let weak: Weak<Self> = Arc::downgrade(&mount);
        let later = later::Later::start(end, move |waiting| {
            let Some(mount) = weak.upgrade() else {
                return;
            };
            let header = waiting.header();
            let (on, parked) = waiting.waited();
            if let Some(waits) = mount.client.stats.waits.of(on) {
                waits.observe(parked.elapsed());
            }
            match waiting.resume() {
                Some(request) => mount.run(request),
                // Its program gave up, and it has been answered.
                None => mount.answered(header),
            }
        })?;
        let pages = pages::Pages::start(device, &notifier, &later, end)?;
        let twice = || io::Error::other("started twice");
        mount.later.set(later).map_err(|_| twice())?;
        mount.pages.set(pages).map_err(|_| twice())?;
        Ok(mount)
    }

    /// Learn which folder the mount's root is, unless a predecessor did. The
    /// server may hold it lent to this very owner, and then answers once the
    /// link has given it back: so the link runs first.
    pub fn find_root(&self, names: &[&[u8]]) -> io::Result<()> {
        if self.owner.state().tree.handle(ROOT).is_some() {
            return Ok(());
        }
        let cred = Cred::default();
        let find = || {
            let mut node = self.client.root(&cred)?;
            for name in names {
                node = self.client.lookup(&cred, &node.handle, name)?;
            }
            Ok(node)
        };
        // A server that says to ask again is waited for: whoever holds what it
        // waits on lets go, or its lease ends.
        let waiter = nfs::Waiter {
            unique: 0,
            opcode: fuse::opcode::LOOKUP,
            node: ROOT.0,
            pid: 0,
            interrupted: None,
        };
        let (began, mut told) = (Instant::now(), false);
        let node: nfs::Node = loop {
            match find() {
                Err(nfs::Error::Later) => {
                    self.client.put_off_for(&waiter, began.elapsed(), &mut told);
                    thread::sleep(PAUSE);
                }
                found => break found.map_err(|e: nfs::Error| io::Error::other(e))?,
            }
        };
        let handle = handle(&node.handle)?;
        Ok(self.owner.state().tree.root(handle, node.attr)?)
    }

    /// Count what a program is told, and how long that took.
    fn record(&self, header: Header, began: Instant, reply: &Reply, at: At) {
        let stats = &self.client.stats;
        let op = Op(header.opcode);
        if matches!(reply, Reply::Nothing) {
            return;
        }
        if let Some(took) = stats.calls.of(op).and_then(|calls| calls.of(at)) {
            took.observe(began.elapsed());
        }
        let (error, from) = match reply {
            Reply::Fail(error) => (*error, Side::Client),
            Reply::Said(error) => (*error, Side::Server),
            Reply::Unknown | Reply::Unanswered => (Errno::IO, Side::Client),
            Reply::Data(_) | Reply::Nothing => return,
        };
        let errno = stats.errors.of(op).and_then(|op| op.of(Given(error)));
        if let Some(errno) = errno {
            errno.add(from, 1);
        }
    }

    /// Count and say a call whose outcome nobody knows.
    fn unknown(&self, header: Header) {
        let stats = &self.client.stats;
        stats.unknown.add(Op(header.opcode), 1);
        let node = NodeId(header.nodeid);
        let inode = self.owner.state().tree.number(node);
        log(format_args!(
            "unknown_outcome_total: request {} ({}) of inode {inode}: answered EIO; \
             it may have happened, or may yet",
            header.unique,
            crate::metrics::op_name(header.opcode),
        ));
    }

    fn run(&self, mut request: Request) {
        let header = request.header();
        let unique = header.unique;
        // What blocks below says so in this request's name.
        let _serving = wait::serving(request.waiting_at());
        self.owner.serving(unique);
        let Some(call) = request.call() else {
            request.fail(Errno::NOSYS);
            return self.answered(header);
        };
        // Before it is taken: what a killed program's lock is taken back to.
        if let Call::Setlk {
            handle,
            owner,
            lock: asked,
            ..
        } = call
            && asked.kind != fuse::LockKind::Unlock
            && !request.recovered()
            && self.note(unique).forgotten != Some(rule::Forgotten::Locked)
        {
            let held = self
                .client
                .held_under(OpenId(handle), nfs::LockOwner(owner));
            if !held.is_empty() {
                lock(&self.had).entry(unique).or_insert(held);
            }
        }
        let ran = || self.ran(unique);
        let mut asked = Asked {
            node: NodeId(header.nodeid),
            unique,
            caller: Caller::new(header.pid, header.uid, header.gid),
            request: &request,
            once: self
                .client
                .request(Unique(unique), &ran)
                .for_program(waiter(&request)),
            at: At::Here,
        };
        let write_back = match &call {
            Call::Write {
                writeback: true, ..
            } => Some(WriteBack::Back),
            // A `close`: the writes of the file were answered before it was
            // sent, and what is waited for may need it (a program started
            // with the file inherited closes it first).
            Call::Flush { .. } => Some(WriteBack::Back),
            // The kernel holds the file's write backs until this is answered:
            // one of a file nothing has open holds none, and waits like any.
            Call::Setattr { changes, .. }
                if changes.set.size.is_some() && self.is_open(NodeId(header.nodeid)) =>
            {
                Some(WriteBack::Held)
            }
            _ => None,
        };
        if write_back.is_some() {
            self.remember(unique, |note| note.write_back = write_back);
        }
        // The bytes of a direct write whose pages the kernel drops.
        let dropped = match &call {
            Call::Write {
                offset,
                data,
                direct,
                ..
            } => cache::dropped(*offset, data.len(), *direct),
            _ => None,
        };
        // Before anything is sent: a PROCEED from here on is for this call too.
        let told = self.later.get().map(later::Later::told).unwrap_or_default();
        // Done already, and waited since for the kernel to drop pages.
        let written = dropped.and_then(|_| self.note(unique).written);
        let done = written.map(|answer| Ok(Reply::Data(answer.to_vec())));
        // Resumed after its program was killed: nothing more is done for it,
        // but for a lock that is had and now given back. A successor finds
        // out what was got by making the call.
        let dead = !request.recovered()
            && request.answered()
            && self.note(unique).forgotten != Some(rule::Forgotten::Locked);
        let handled = match done.or_else(|| self.replayed(&asked, &call)) {
            _ if dead => Ok(Reply::Fail(Errno::INTR)),
            Some(handled) => handled,
            None if self.unsynced(unique) => Ok(Reply::Fail(Errno::IO)),
            // Not a write back: the kernel holds pages while it is out, which
            // what it would wait for may need.
            None if matches!(
                call,
                Call::Write {
                    writeback: false,
                    ..
                } | Call::Setattr { .. }
            ) && request.behind_the_dead() =>
            {
                Err(Step::Held)
            }
            // [`cache::dropped`]: what is stored in mapped pages goes first.
            None => match dropped
                .filter(|_| self.note(unique).forgotten.is_none() && self.opened_twice(asked.node))
            {
                Some(range) => Err(Step::Pages {
                    node: asked.node,
                    range,
                    grown: None,
                    then: rule::Forgotten::Flushed,
                    drop_pages: true,
                }),
                None => self.dispatch(&mut asked, call),
            },
        };
        let step = match handled {
            Ok(reply) => Step::Done(reply),
            Err(step) => step,
        };
        // [`cache::dropped`]: the pages go before the kernel hears of the
        // write.
        let step = match (step, dropped) {
            // The kernel drops every page of a killed program's write anyway.
            (Step::Done(Reply::Data(data)), Some(range))
                if written.is_none() && !request.answered() =>
            {
                match data.first_chunk().copied() {
                    Some(answer) => {
                        self.remember(unique, |note| note.written = Some(answer));
                        Step::Pages {
                            node: asked.node,
                            range,
                            grown: None,
                            then: rule::Forgotten::Wrote,
                            drop_pages: true,
                        }
                    }
                    None => Step::Done(Reply::Data(data)),
                }
            }
            (step, _) => step,
        };
        let pause = |tries: u32| PAUSE.saturating_mul(1 << tries.min(7)).min(LONGEST_PAUSE);
        match step {
            Step::Leave => {
                drop(asked);
                match request.wait() {
                    // Never taken up: it stays where it waits.
                    Some(waiting) => std::mem::forget(waiting),
                    None => self.answered(header),
                }
            }
            Step::Done(reply) => {
                let (once, at) = (asked.once, asked.at);
                probe::at(Point::Replying, unique);
                let began = request.began();
                // The slots are held until the program has its answer.
                let told = match &reply {
                    Reply::Data(data) => request.try_reply(data),
                    Reply::Fail(error) | Reply::Said(error) => request.try_fail(*error),
                    Reply::Unknown | Reply::Unanswered => request.try_fail(Errno::IO),
                    Reply::Nothing => {
                        request.done();
                        Ok(())
                    }
                };
                drop(once);
                match told {
                    Ok(()) => {
                        // Only now: the program is not kept waiting for the
                        // counting.
                        self.record(header, began, &reply, at);
                        let change = matches!(
                            header.opcode,
                            fuse::opcode::WRITE
                                | fuse::opcode::SETATTR
                                | fuse::opcode::CREATE
                                | fuse::opcode::MKDIR
                                | fuse::opcode::MKNOD
                                | fuse::opcode::SYMLINK
                                | fuse::opcode::LINK
                                | fuse::opcode::UNLINK
                                | fuse::opcode::RMDIR
                                | fuse::opcode::RENAME
                                | fuse::opcode::RENAME2
                                | fuse::opcode::SETLK
                                | fuse::opcode::SETLKW
                        );
                        if matches!(reply, Reply::Unknown)
                            || (matches!(reply, Reply::Unanswered) && change)
                        {
                            self.unknown(header);
                        }
                        lock(&self.had).remove(&unique);
                    }
                    // Its program was killed, and told so then.
                    Err(request) => {
                        self.record(header, began, &Reply::Fail(Errno::INTR), at);
                        self.give_up(request, &reply);
                    }
                }
                probe::at(Point::Replied, unique);
                self.answered(header);
                self.clear_if_done();
            }
            Step::Park { seen, on } => {
                drop(asked);
                request.waits_on(on);
                self.park(request, seen);
            }
            Step::Pages {
                node,
                range,
                grown,
                then,
                drop_pages,
            } => {
                drop(asked);
                // Writing pages out is a change of the file, which whatever
                // this call holds at the server must not be in the way of.
                self.let_go(unique);
                self.remember(unique, |note| note.forgotten = Some(then));
                // A signal that would end a wait for another's lock would here
                // leave the lock held, or not let go: only a kill does, and
                // the program's close lets go.
                request.waits_on(On::KernelPages);
                let Some(waiting) = request.wait_until_killed() else {
                    return self.answered(header);
                };
                match self.pages.get() {
                    Some(pages) => pages.forget(pages::Forget {
                        node,
                        range,
                        grown,
                        then,
                        drop_pages,
                        waiting,
                    }),
                    None => drop(waiting),
                }
            }
            Step::Held => {
                drop(asked);
                let free = self.let_go(unique);
                let tries = self.note(unique).tries;
                self.remember(unique, |note| note.tries = tries.saturating_add(1));
                request.waits_on(On::ServerStillRunning);
                let Some(waiting) = request.wait() else {
                    return self.answered(header);
                };
                if let Some(later) = self.later.get() {
                    later.after(pause(tries), told, waiting, free);
                }
            }
            Step::Again => {
                drop(asked);
                // The server may be waiting for a folder lent to this program:
                // the call that waits holds none. Made again, it is decided
                // again.
                let free = self.let_go(unique);
                let mut note = self.note(unique);
                let tries = note.tries;
                let since = *note.put_off.get_or_insert_with(Instant::now);
                self.client
                    .put_off_for(&waiter(&request), since.elapsed(), &mut note.told);
                self.remember(unique, |kept| {
                    kept.tries = tries.saturating_add(1);
                    (kept.put_off, kept.told) = (note.put_off, note.told);
                });
                request.waits_on(On::ServerLater);
                let Some(waiting) = request.wait() else {
                    return self.answered(header);
                };
                if let Some(later) = self.later.get() {
                    later.after(pause(tries), told, waiting, free);
                }
            }
        }
    }

    /// Whether a RELEASE of `asked`'s file that the kernel sent before it is
    /// not yet answered. The kernel does not wait for one, so a program's
    /// `close` has returned while the `flock` and OFD locks it ended are still
    /// held: a lock found in the way then is not believed, and is asked about
    /// again. Only an earlier one counts, so closes that follow cannot put a
    /// call off for ever.
    ///
    /// Asked before the lock is looked for, never after: a RELEASE may end and
    /// be answered in between, and what was found would then be believed.
    fn closing(&self, asked: &Asked<'_, '_>) -> bool {
        let releases = lock(&self.releases);
        let mut earlier = releases.range(..asked.unique);
        earlier.any(|(_, node)| *node == asked.node)
    }

    /// Whether the writes `unique` waited for are not known to be answered.
    fn unsynced(&self, unique: u64) -> bool {
        let pages = self.pages.get();
        pages.is_some_and(|p| lock(&p.unsynced).remove(&unique))
    }

    fn park(&self, request: Request, seen: u64) {
        let header = request.header();
        let Some(later) = self.later.get().cloned() else {
            request.fail(Errno::IO);
            return self.answered(header);
        };
        let Some(waiting) = request.wait() else {
            return self.answered(header);
        };
        let again = later.clone();
        let wake = Box::new(move || again.wake(waiting));
        let due = self.owner.state().park(seen, wake);
        if let Some(wake) = due {
            wake();
        }
    }

    /// The program has its answer to `unique`: its request at the server is
    /// over, its entry may leave the ring, and what it wanted is asked for.
    fn answered(&self, asked: Header) {
        let unique = asked.unique;
        // Only these can have an entry: no other request takes either lock.
        match asked.opcode {
            fuse::opcode::RELEASE => {
                lock(&self.releases).remove(&unique);
            }
            fuse::opcode::SETLKW => lock(&self.programs).done(unique),
            _ => {}
        }
        self.cross_done(unique);
        if let Err(e) = self.owner.answered(unique) {
            log(format_args!(
                "what the server holds could not be let go: {e}"
            ));
        }
        lock(&self.had).remove(&unique);
        let note = lock(&self.notes).remove(&unique);
        if note.is_some_and(|note| note.appended) {
            self.appends.fetch_sub(1, Ordering::SeqCst);
        }
        if let Some(folder) = note.and_then(|note| note.wants) {
            // Still not to be asked for: the request in the way wants it too.
            let _asked = self.ask_for(folder);
        }
    }

    /// Begin again after a loss, once no file it took is open.
    fn clear_if_done(&self) {
        if !self.owner.holder(|h| h.lost) || self.client.any_lost() {
            return;
        }
        match self.owner.clear() {
            Ok(true) => {
                if let Some(link) = lock(&self.link).as_ref() {
                    link.renew();
                }
            }
            Ok(false) => {}
            Err(e) => log(format_args!("a lost log could not be set aside: {e}")),
        }
    }

    /// For good, before the process ends: send no more `O_APPEND` writes, and
    /// wait until `by` for those sent to be answered. One cut off between the
    /// two could only be answered EIO; one not sent waits for the successor.
    /// Returns how many are still out.
    pub(crate) fn finish_appends(&self, by: Instant) -> usize {
        self.ending.store(true, Ordering::SeqCst);
        loop {
            let left = self.appends.load(Ordering::SeqCst);
            if left == 0 || Instant::now() >= by {
                return left;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The one place a request goes to the owned answers or to the server.
    fn dispatch(&self, asked: &mut Asked<'_, '_>, call: Call<'_>) -> Handled {
        // No program's lookup says these: the kernel asks for a file handle.
        if let Call::Lookup {
            name: name @ (b"." | b".."),
        } = call
        {
            return self.by_id(asked, name);
        }
        if let Call::Release {
            directory: false,
            handle,
            ..
        } = call
        {
            lock(&self.programs).closed(handle);
        }
        // A `flock` the open mode does not allow is EBADF, as the Linux NFS
        // client's is, lent folder or not: the server's lock needs that
        // access, also for one answered here and taken there later. A record
        // lock's is refused by the VFS.
        if let Call::Setlk {
            handle,
            lock,
            flock: true,
            ..
        } = call
            && lock.kind != LockKind::Unlock
            && self
                .client
                .lacks(OpenId(handle), lock.kind == LockKind::Write)
        {
            return Ok(Reply::Fail(Errno::BADF));
        }
        match self.own(asked, &call)? {
            Some(reply) => Ok(reply),
            None => self.served(asked, call),
        }
    }

    /// Answered by the server; the handlers here never ask who owns what.
    fn served(&self, asked: &mut Asked<'_, '_>, call: Call<'_>) -> Handled {
        asked.at = At::Server;
        if matches!(
            call,
            Call::Write { .. }
                | Call::Create { .. }
                | Call::Mkdir { .. }
                | Call::Mknod { .. }
                | Call::Symlink { .. }
                | Call::Unlink { .. }
                | Call::Rmdir { .. }
                | Call::Rename { .. }
                | Call::Link { .. }
                | Call::Setattr { .. }
        ) {
            probe::at(Point::Plain, asked.unique);
        }
        Ok(match call {
            Call::Lookup { name } => self.lookup(asked, name)?,
            Call::Forget { lookups } => self.forget([(asked.node, lookups)]),
            Call::BatchForget { pairs } => {
                let pairs = pairs.chunks_exact(16).filter_map(|pair| {
                    let (node, count) = pair.split_first_chunk::<8>()?;
                    let count = u64::from_ne_bytes(*count.first_chunk()?);
                    Some((NodeId(u64::from_ne_bytes(*node)), count))
                });
                self.forget(pairs)
            }
            Call::Getattr { .. } => self.getattr(asked)?,
            Call::Setattr { handle, changes } => self.setattr(asked, handle, changes)?,
            Call::Readlink => self.readlink(asked)?,
            Call::Symlink { name, target } => {
                self.make(asked, name, nfs::Special::Symlink(target), 0o777)?
            }
            Call::Mknod { name, mode, .. } => self.mknod(asked, name, mode)?,
            Call::Mkdir { name, mode } => {
                self.make(asked, name, nfs::Special::Directory, mode & 0o7777)?
            }
            Call::Unlink { name } | Call::Rmdir { name } => self.remove(asked, name)?,
            Call::Rename {
                name,
                to,
                new_name,
                flags,
            } => self.rename(asked, name, NodeId(to), new_name, flags)?,
            Call::Link { node, name } => self.link(asked, NodeId(node), name)?,
            Call::Open {
                directory: true, ..
            } => Reply::Data(reply::opened(0, 0).to_vec()),
            Call::Open { flags, .. } => self.open(asked, flags)?,
            Call::Create { name, flags, mode } => self.create(asked, name, flags, mode)?,
            Call::Read {
                handle,
                offset,
                size,
            } => self.read(handle, offset, size)?,
            Call::Write {
                handle,
                offset,
                data,
                append,
                writeback,
                ..
            } => self.write(
                asked,
                handle,
                offset,
                data,
                (append && !writeback, writeback),
            )?,
            Call::Readdir {
                handle,
                offset,
                size,
                plus: false,
            } => self.unowned_list(asked, handle, offset, size)?,
            Call::Release {
                directory: false,
                handle,
                flock,
            } => self.release(asked, handle, flock)?,
            Call::Release { handle, .. } => self.releasedir(asked.node, handle)?,
            Call::Destroy => Reply::Data(Vec::new()),
            Call::Flush { handle, owner } => self.flush(asked, handle, owner)?,
            Call::Fsync {
                directory, handle, ..
            } => self.fsync(asked, (!directory).then_some(handle))?,
            Call::Statfs => self.statfs(asked)?,
            Call::Getlk {
                handle,
                owner,
                lock,
            } => self.getlk(asked, handle, owner, lock)?,
            Call::Setlk {
                handle,
                owner,
                lock,
                flock,
                wait,
            } => self.setlk(asked, handle, (owner, lock), flock, wait)?,
            // Our server has no extended attributes, and the kernel stops
            // asking; it does the rest itself or says it cannot.
            Call::Setxattr { .. }
            | Call::Getxattr { .. }
            | Call::Listxattr { .. }
            | Call::Removexattr { .. }
            | Call::Fallocate { .. }
            | Call::Lseek { .. }
            | Call::CopyFileRange { .. }
            | Call::Readdir { plus: true, .. } => Reply::Fail(Errno::NOSYS),
            // The transport's own.
            Call::Interrupt { .. } => Reply::Fail(Errno::NOSYS),
        })
    }
}

/// The server's handle: 16 bytes.
fn handle(bytes: &[u8]) -> io::Result<Handle> {
    let why = "a file handle of another length than the server's";
    bytes
        .try_into()
        .map(Handle)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, why))
}

/// The attributes of `node` as they are shown, which a reply about it needs.
fn held_node(state: &crate::owner::State, node: NodeId) -> Result<Attr, Errno> {
    state.tree.attr(node).ok_or(Errno::STALE)
}

/// The handle of `node`, which a call that goes to the server needs.
fn held(state: &crate::owner::State, node: NodeId) -> Result<Handle, Step> {
    let found = if node == ROOT || state.tree.attr(node).is_some() {
        state.tree.handle(node)
    } else {
        None
    };
    found.ok_or_else(|| Step::fail(Errno::STALE))
}

impl fuse::Filesystem for Mount {
    fn serving(&self, calls: fuse::Calls) {
        // A mount is served once.
        let _ = self.calls.set(calls);
    }

    fn handle(&self, request: Request) {
        self.run(request);
    }

    fn taken(&self, header: Header) {
        // Noted before the next request is read: see `closing`.
        if header.opcode == fuse::opcode::RELEASE {
            lock(&self.releases).insert(header.unique, NodeId(header.nodeid));
        }
    }

    fn refused(&self, header: Header) {
        self.answered(header);
    }

    fn gave_up(&self, header: Header) {
        self.unknown(header);
        self.answered(header);
    }
}
