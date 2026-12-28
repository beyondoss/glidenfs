//! The mounted folder: each request of the guest kernel, put to the holder's
//! kernel and then answered by the server.
mod attr;
mod caller;
mod files;
mod later;
mod names;
mod own;
mod pages;
mod replay;
mod rule;
mod waits;
mod worker;

pub use crate::platform::{Platform, Snapshots, VMCLOCK};
pub use worker::{BOOT_ID, FUSE, Settings, attach, platform, work};

use caller::Caller;

use crate::{
    cache,
    fuse::{self, Call, Header, Notifier, Request, reply},
    log,
    nfs::{self, Client, Cred, Unique},
    owner::Owner,
    probe::{self, Point},
    ring,
    sync::lock,
    syncer,
    tree::{self, Handle, ROOT},
};
use glidenfs_kernels::ownership::{NodeId, holder::WriteBack};
use glidenfs_wire::attr::Attr;
use rustix::io::Errno;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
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
    /// The kernel expects nothing.
    Nothing,
}

/// How far a request got.
#[derive(Debug)]
enum Step {
    /// It is over.
    Done(Reply),
    /// It waits for an event of the server; `seen` is [`Owner`]'s count of them
    /// when it was told to.
    Park { seen: u64 },
    /// The server says not now: make it again after a pause.
    Again,
    /// The writes of `node` have to be answered, or the kernel to forget its
    /// pages, first; `grown` moves its length up. The call is made again after.
    Pages {
        node: NodeId,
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
                Self::fail(attr::error(&error))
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
}

impl Served {
    fn of(node: NodeId) -> Self {
        Self {
            node,
            gave_back: false,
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
    /// The platform's word, whether a folder may be borrowed at all, and the
    /// folder a copy keeps its new name in.
    platform: OnceLock<(Platform, bool, PathBuf)>,
    /// Held, one for each folder, while its names are learnt.
    filling: Mutex<HashMap<NodeId, Arc<Mutex<()>>>>,
    /// When folders were last asked for.
    asked: Mutex<own::Asks>,
}

impl Mount {
    /// Serve `owner`'s nodes from `client`'s export. [`Mount::find_root`] says
    /// which folder of it, before the first request.
    pub fn new(
        client: Arc<Client>,
        owner: Arc<Owner>,
        mount: ring::Mount,
        notifier: Notifier,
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
            releases: Mutex::default(),
            programs: Mutex::default(),
            opens: Mutex::default(),
            listings: Mutex::default(),
            later: OnceLock::new(),
            pages: OnceLock::new(),
            link: Mutex::default(),
            platform: OnceLock::new(),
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
        thread::Builder::new().spawn(move || {
            loop {
                let node = notices.next();
                if let Err(e) = listings.inode(node.0) {
                    log(format_args!("the kernel kept a listing of {}: {e}", node.0));
                }
            }
        })?;
        let weak: Weak<Self> = Arc::downgrade(&mount);
        let later = later::Later::start(move |waiting| {
            let Some(mount) = weak.upgrade() else {
                return;
            };
            let header = waiting.header();
            match waiting.resume() {
                Some(request) => mount.run(request),
                // Its program gave up, and it has been answered.
                None => mount.answered(header),
            }
        })?;
        let pages = pages::Pages::start(&notifier, &later)?;
        let twice = || io::Error::other("started twice");
        mount.later.set(later).map_err(|_| twice())?;
        mount.pages.set(pages).map_err(|_| twice())?;
        Ok(mount)
    }

    /// The server says what it told to wait may be asked again.
    fn proceed(&self) {
        if let Some(later) = self.later.get() {
            later.proceed();
        }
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

    fn run(&self, request: Request) {
        let header = request.header();
        let unique = header.unique;
        let Some(call) = request.call() else {
            request.fail(Errno::NOSYS);
            return self.answered(header);
        };
        if let Some(reply) = self.of_a_sync(header.pid, &call) {
            request.reply(&reply);
            return self.answered(header);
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
        };
        let write_back = match &call {
            // What the wait for writes itself asks: opening the mount's folder
            // to sync it looks its attributes up. A grant over that folder is
            // waiting for the answer.
            _ if self.by_a_sync(header.pid) => Some(WriteBack::Back),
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
        // Before anything is sent: a PROCEED from here on is for this call too.
        let told = self.later.get().map(later::Later::told).unwrap_or_default();
        let handled = match self.replayed(&asked, &call) {
            Some(handled) => handled,
            None if self.unsynced(unique) => Ok(Reply::Fail(Errno::IO)),
            None => self.dispatch(&mut asked, call),
        };
        let step = match handled {
            Ok(reply) => Step::Done(reply),
            Err(step) => step,
        };
        let pause = |tries: u32| PAUSE.saturating_mul(1 << tries.min(7)).min(LONGEST_PAUSE);
        match step {
            Step::Done(reply) => {
                let once = asked.once;
                probe::at(Point::Replying, unique);
                match reply {
                    Reply::Data(data) => {
                        // The slots are held until the program has its answer.
                        drop(call_and_keep(request, |r| r.reply(&data), once));
                    }
                    Reply::Fail(error) => {
                        drop(call_and_keep(request, |r| r.fail(error), once));
                    }
                    Reply::Nothing => request.done(),
                }
                probe::at(Point::Replied, unique);
                if self.ended(header) {
                    self.clear_lost();
                }
            }
            Step::Park { seen } => {
                drop(asked);
                self.park(request, seen);
            }
            Step::Pages {
                node,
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
                let Some(waiting) = request.wait_until_killed() else {
                    return self.answered(header);
                };
                match self.pages.get() {
                    Some(pages) => pages.forget(pages::Forget {
                        node,
                        grown,
                        then,
                        drop_pages,
                        waiting,
                    }),
                    None => drop(waiting),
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
                let Some(waiting) = request.wait() else {
                    return self.answered(header);
                };
                if let Some(later) = self.later.get() {
                    later.after(pause(tries), told, waiting, free);
                }
            }
        }
    }

    /// Whether the caller `pid` is a thread that syncs the mount for us.
    fn by_a_sync(&self, pid: u32) -> bool {
        let pages = self.pages.get();
        pages.is_some_and(|p| p.asking.is_asking(pid))
    }

    /// The answer to a request that opening the folder for `syncfs` made
    /// (`syncer.rs`): it asks nothing of anybody.
    fn of_a_sync(&self, pid: u32, call: &Call<'_>) -> Option<Vec<u8>> {
        let asked_by_us = || self.by_a_sync(pid);
        match *call {
            Call::Open { .. } if asked_by_us() => {
                Some(reply::opened(syncer::HANDLE, cache::OPEN_FLAGS).to_vec())
            }
            Call::Release { handle, .. } if handle == syncer::HANDLE => Some(Vec::new()),
            _ => None,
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
        asked.request.earlier_taken();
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
        self.ended(asked);
    }

    /// [`Mount::answered`]; true where the log is lost.
    fn ended(&self, asked: Header) -> bool {
        let unique = asked.unique;
        // Only these can have an entry: no other request takes either lock.
        match asked.opcode {
            fuse::opcode::RELEASE => {
                lock(&self.releases).remove(&unique);
            }
            fuse::opcode::SETLKW => lock(&self.programs).done(unique),
            _ => {}
        }
        let ended = self.owner.answered_uncrossed(unique).unwrap_or_else(|| {
            self.crossed(unique);
            self.owner.answered(unique)
        });
        if let Err(e) = ended.released {
            log(format_args!(
                "what the server holds could not be let go: {e}"
            ));
        }
        let note = lock(&self.notes).remove(&unique);
        if let Some(folder) = note.and_then(|note| note.wants) {
            // Still not to be asked for: the request in the way wants it too.
            let _asked = self.ask_for(folder);
        }
        ended.lost
    }

    /// Begin again after a loss, once no file it took is open.
    fn clear_if_done(&self) {
        if self.owner.holder(|h| h.lost) {
            self.clear_lost();
        }
    }

    /// [`Mount::clear_if_done`] where the log is known to be lost.
    fn clear_lost(&self) {
        if self.client.any_lost() {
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
        match self.own(asked, &call)? {
            Some(reply) => Ok(reply),
            None => self.served(asked, call),
        }
    }

    /// Answered by the server; the handlers here never ask who owns what.
    fn served(&self, asked: &mut Asked<'_, '_>, call: Call<'_>) -> Handled {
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
            } => self.write(asked, handle, offset, data, append && !writeback)?,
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

/// Answer, then let go of the slots: a successor that finds the request
/// unanswered must find its server calls too.
fn call_and_keep<T>(request: Request, answer: impl FnOnce(Request), held: T) -> T {
    answer(request);
    held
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
    fn handle(&self, request: Request) {
        self.run(request);
    }

    fn taken(&self, header: Header) {
        // Noted before it is run, here or by another reader: see `closing`.
        if header.opcode == fuse::opcode::RELEASE {
            lock(&self.releases).insert(header.unique, NodeId(header.nodeid));
        }
    }

    fn refused(&self, header: Header) {
        self.answered(header);
    }
}
