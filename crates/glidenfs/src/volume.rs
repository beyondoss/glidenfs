//! Each authority holds a pinned volume directory. No client-supplied absolute
//! paths, process working-directory changes or path concatenation during lookup.
use crate::status::{
    ACCESS, BAD_STATE, BADHANDLE, BADNAME, DELAY, INVAL, ISDIR, NAMETOOLONG, NO_FH, NOENT, NOTDIR,
    NOTSUPP, ROFS, SERVERFAULT, STALE, SYMLINK, WRONG_TYPE, XDEV,
};
use crate::{
    nfs::{Budget, Op},
    session::{ClientId, lock, random},
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
use glidenfs_kernels::shares::{Modes, Scan};
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use std::{
    collections::{HashMap, HashSet},
    fs::{File, Metadata, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::{
        Arc, Mutex, RwLock, RwLockReadGuard, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
};

mod access;
pub(crate) mod args;
mod attrs;
pub(crate) use attrs::Bitmap;
#[cfg(test)]
pub(crate) use attrs::zero_offsets;
mod cache;
mod courtesy;
mod creation;
mod data;
mod durable;
#[cfg(test)]
pub(crate) use durable::Directory as DurableDirectory;
/// A test arms a syscall fault for its thread, then drives COMPOUND.
#[cfg(all(test, feature = "fixture"))]
pub(crate) use durable::fault::arm as arm_fault;
/// The revocation marker's crash window is a fault point of its own.
#[cfg(feature = "krb5i")]
pub(crate) use durable::fault::{Point as FaultPoint, hit as hit_fault};
mod epoch;
#[cfg(test)]
pub(crate) use recovery::{object_id, scan_reserving};
#[cfg(test)]
pub(crate) mod ext4;
mod grace;
mod snapshot;
use creation::Creation;
#[cfg(test)]
pub(crate) use snapshot::{Kind as SnapshotKind, LIMIT as SNAPSHOT_LIMIT, Records, Snapshot};
#[cfg(all(test, feature = "fixture"))]
mod fault_rows;
#[cfg(test)]
mod gaps;
mod locks;
mod namespace;
#[cfg(test)]
mod namespace_gaps;
mod open;
#[cfg(test)]
mod persistent_rows;
mod recovery;
mod state;
#[cfg(test)]
mod state_gaps;
mod storage;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod unprivileged;
#[cfg(test)]
mod wire;
mod writeback;
use args::Secinfo;
pub(crate) use state::StateId;
use state::{Grants, Other};
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);
impl From<io::Error> for Status {
    fn from(error: io::Error) -> Self {
        rustix::io::Errno::from_io_error(&error).map_or(Self(5), Self::from)
    }
}

impl From<rustix::io::Errno> for Status {
    fn from(errno: rustix::io::Errno) -> Self {
        use rustix::io::Errno;
        // RFC 5662 nfsstat4 numbers are independent of the host errno ABI.
        match errno {
            Errno::PERM => Self(1),
            Errno::NOENT => NOENT,
            Errno::NXIO => Self(6),
            Errno::ACCESS => Self(13),
            Errno::EXIST => Self(17),
            Errno::XDEV => Self(18),
            Errno::NOTDIR => Self(20),
            Errno::ISDIR => Self(21),
            Errno::INVAL => INVAL,
            Errno::FBIG => Self(27),
            Errno::NOSPC => Self(28),
            Errno::ROFS => Self(30),
            Errno::MLINK => Self(31),
            Errno::NAMETOOLONG => Self(63),
            Errno::NOTEMPTY => Self(66),
            Errno::DQUOT => Self(69),
            Errno::STALE => STALE,
            Errno::LOOP => Self(10029),
            Errno::MFILE | Errno::NFILE | Errno::NOMEM => DELAY,
            _ => Self(5),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key(u64, u64);
impl From<&Metadata> for Key {
    fn from(m: &Metadata) -> Self {
        Key(m.dev(), m.ino())
    }
}
const CHILD_ID_BYTES: usize = 16;
struct Node {
    key: Key,
    // An inode's type is immutable while this descriptor pins it. Special
    // files stay O_PATH throughout their lifetime, even during SETATTR.
    kind: fs::FileType,
    detached: AtomicBool,
    // Special stateids have no OPEN protecting their access (RFC 8881 §9.1).
    anonymous: RwLock<()>,
    sync: Mutex<()>,
    pending: Mutex<writeback::Pending>,
    id: Vec<u8>,
    file: File,
    // Serialize namespace changes only within the affected directory.
    namespace: Mutex<Option<Box<attrs::Checkpoint>>>,
    generation: Mutex<u64>,
}
impl Node {
    // The generation lock serializes all link changes for this inode.
    // Read before changing the namespace so cleanup never has to stat a
    // victim after a successful destructive syscall.
    fn remove_link(
        &self,
        op: impl FnOnce(bool) -> rustix::io::Result<()>,
    ) -> rustix::io::Result<()> {
        let st = fs::fstat(&self.file)?;
        let directory = fs::FileType::from_raw_mode(st.st_mode).is_dir();
        op(directory)?;
        if st.st_nlink == 1 || directory {
            self.detached.store(true, Ordering::Release);
        }
        Ok(())
    }
    // RFC 8881 §18.13.4: a symbolic link as the current filehandle is
    // NFS4ERR_SYMLINK, every other non-directory is NFS4ERR_NOTDIR.
    fn directory_or(&self, other: Status) -> Result<()> {
        match self.kind {
            fs::FileType::Directory => Ok(()),
            fs::FileType::Symlink => Err(SYMLINK),
            _ => Err(other),
        }
    }
    fn detached(&self) -> bool {
        self.detached.load(Ordering::Acquire)
    }

    fn change(&self) -> Result<u64> {
        Ok(*lock(&self.generation)?)
    }

    fn snapshot(&self) -> Result<(Metadata, u64)> {
        let generation = lock(&self.generation)?;
        Ok((self.file.metadata()?, *generation))
    }

    fn modify(&self, op: impl FnOnce() -> io::Result<()>) -> Result<()> {
        let mut generation = lock(&self.generation)?;
        let next = next_change(*generation)?;
        op()?;
        *generation = next;
        Ok(())
    }
}

// Acquire generation locks last, after namespace and open-state locks.
// Aliases must advance once. Never hold these locks across a durability wait.
fn mutate_namespace<const N: usize>(
    mut nodes: [&Node; N],
    op: impl FnOnce() -> Result<()>,
) -> Result<()> {
    nodes.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let mut guards = Vec::with_capacity(N);
    let mut previous = None;
    for node in nodes {
        if previous != Some(&node.id) {
            guards.push(lock(&node.generation)?);
            previous = Some(&node.id);
        }
    }
    let next = guards
        .iter()
        .map(|guard| next_change(**guard))
        .collect::<Result<Vec<_>>>()?;
    op()?;
    for (guard, next) in guards.iter_mut().zip(next) {
        **guard = next;
    }
    Ok(())
}

// The epoch is durable before this export serves (epoch::reserve), so every
// change value of this instance lies above every earlier one's. An export
// without recovery state has no earlier instance to repeat. Returns the write
// verifier and the epoch.
fn instance_epoch(path: &Path, recovery: Option<&recovery::Index>) -> io::Result<([u8; 8], u64)> {
    let Some(index) = recovery else {
        return Ok((random()?, 1));
    };
    let verifier = epoch::reserve(
        path.parent().ok_or(io::ErrorKind::InvalidInput)?,
        &index.key,
        &index.root,
    )?;
    Ok((verifier, epoch::counter(verifier, &index.key)))
}

impl Volume {
    // The steps after a namespace change took effect: fault seam and catalog
    // updates. The change is on the file system and cannot be taken back, so an
    // error reply would tell the client it did not happen, and a retry would act
    // on a changed namespace (fail loud: it happened exactly once, or it failed
    // and was cleaned up). The catalog is a cache of routes for cold handles. If
    // its update failed it may disagree with the disk, so the entries of the
    // `affected` objects are dropped: the next LOOKUP registers the routes it
    // reads from the disk, and a cold handle of one is STALE until then. The
    // failure is reported with a count (`catalog_repairs`), never returned.
    fn after_effect<'a>(
        &self,
        op: &str,
        affected: impl IntoIterator<Item = &'a Node>,
        steps: impl FnOnce() -> Result<()>,
    ) {
        let Err(status) = steps() else { return };
        let repaired = lock(&self.handles).map(|mut handles| {
            for node in affected {
                handles.catalog.forget(&node.id);
            }
        });
        let count = self
            .catalog_repairs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        crate::server::report(format_args!(
            "catalog_repairs={count}: {op} took effect; the handle catalog was not updated \
             ({status:?}); entries dropped: {}",
            repaired.is_ok()
        ));
    }
}

// The value after one more mutation. An exhausted sequence fails the
// operation before it takes effect (kernels::change::advance).
fn next_change(current: u64) -> Result<u64> {
    glidenfs_kernels::change::advance(current).ok_or_else(|| {
        crate::server::report(format_args!("change attribute sequence exhausted"));
        SERVERFAULT
    })
}

struct Handles {
    catalog: cache::Catalog,
    limit: usize,
    reservations: usize,
    evicted: bool,
    order: std::collections::VecDeque<Key>,
    objects: HashMap<Key, Arc<Node>>,
    by_id: HashMap<Vec<u8>, Arc<Node>>,
}
impl Handles {
    fn forget(&mut self, node: &Arc<Node>) {
        if self
            .objects
            .get(&node.key)
            .is_some_and(|current| Arc::ptr_eq(current, node))
        {
            self.order.retain(|k| *k != node.key);
            self.objects.remove(&node.key);
            self.by_id.remove(&node.id);
        }
    }
}
struct Open {
    id: StateId,
    grants: Grants,
    owner: Vec<u8>,
    client: ClientId,
    node: Arc<Node>,
    fd: Arc<data::Descriptor>,
    access: u32,
    deny: u32,
}
enum IoFile<'a> {
    Open(Arc<data::Descriptor>),
    Anonymous {
        file: File,
        _shares: RwLockReadGuard<'a, ()>,
    },
}
impl std::ops::Deref for IoFile<'_> {
    type Target = File;
    fn deref(&self) -> &File {
        match self {
            Self::Open(fd) => fd,
            Self::Anonymous { file, .. } => file,
        }
    }
}
/// Lock order. Take a lock only while holding locks that are above it in
/// this table, never one below it. Every site was checked against the code.
///
/// | rank | lock | held together with |
/// |------|------|--------------------|
/// | 1 | `grace.book` (volume/grace.rs) | then `opens` and `locks` (`has_state`), then `reclaimed` (`complete`, `grant`); a `Grant` holds it through the request, `Ordinary` only while a courtesy client exists |
/// | 2 | the node's directory locks, in handle order for rename (volume/namespace.rs), then its `anonymous` set | before `opens` (writeback) |
/// | 3 | `opens` | then `locks`, `handles`, `reclaimed` (`release_clients`); `handles` (`retire`) |
/// | 4 | `locks` | then `handles`, `reclaimed` |
/// | 5 | `handles` | then `reclaimed` |
/// | 6 | `reclaimed`, `courtesy` (volume/courtesy.rs) | leaves: only a pool's counts are taken under them |
/// | 7 | `writeback.sync`, then `pending`, then the node's `generation` | after `opens` (volume/writeback.rs) |
/// | 8 | a pool's counts (pool.rs): `writeback` permits, `lock_share` units | a leaf, taken last under any lock above, never held across a call |
///
/// A new lock goes into this table, at the rank its acquisitions force.
pub(crate) struct Volume {
    root: Arc<Node>,
    max_file_size: u64,
    recovery: Option<recovery::Index>,
    identity_key: [u8; 32],
    open_limit: usize,
    data_slots: data::Slots,
    grace: Option<grace::Grace>,
    // Clients that sent a global RECLAIM_COMPLETE. The only copy of that
    // fact: `grace::Volume::complete` writes it, `grant` reads it.
    reclaimed: Mutex<HashSet<ClientId>>,
    pseudo: Vec<u8>,
    handles: Mutex<Handles>,
    locks: Mutex<Vec<locks::Owner>>,
    opens: Mutex<HashMap<Other, Open>>,
    verifier: [u8; 8],
    // First change value of every object in this instance (kernels::change).
    change_seed: u64,
    // Source of unique stateid "other" values (see StateId::new).
    boot: [u8; 4],
    stateids: std::sync::atomic::AtomicU64,
    /// Namespace changes whose catalog update failed and was repaired by
    /// dropping the affected entries (`after_effect`).
    catalog_repairs: std::sync::atomic::AtomicU64,
    writeback: writeback::Writeback,
    /// This export's share of the process lock-owner pool (rank 4, with `locks`).
    lock_share: crate::pool::Share,
    courtesy: courtesy::Table,
    /// Requests refused at a lock-table cap.
    refused: crate::server::Counter,
}
/// The process-wide pools every export's volume draws on
/// (verify/isolation-design.md 3.3, M4): one floor per export in each, so no
/// export's writeback permits or lock memory can be taken by a neighbour.
pub(crate) struct Pools {
    writeback: Arc<crate::pool::Pool>,
    locks: Arc<crate::pool::Pool>,
    courtesy: Arc<crate::pool::Pool>,
}

/// One export's handles on [`Pools`].
pub(crate) struct Shares {
    writeback: crate::pool::Share,
    locks: crate::pool::Share,
    courtesy: crate::pool::Share,
}

impl Pools {
    pub(crate) fn new(exports: usize) -> io::Result<Self> {
        Ok(Self {
            writeback: crate::pool::Pool::new(writeback::SHAPE, exports)?,
            locks: crate::pool::Pool::new(locks::SHAPE, exports)?,
            courtesy: crate::pool::Pool::new(courtesy::SHAPE, exports)?,
        })
    }
    pub(crate) fn share(&self, export: usize) -> io::Result<Shares> {
        let unknown = || io::Error::from(io::ErrorKind::InvalidInput);
        Ok(Shares {
            writeback: self.writeback.share(export).ok_or_else(unknown)?,
            locks: self.locks.share(export).ok_or_else(unknown)?,
            courtesy: self.courtesy.share(export).ok_or_else(unknown)?,
        })
    }
}

impl Shares {
    /// Pools for one export that serves nothing else, as fixtures need.
    #[cfg(test)]
    pub(crate) fn solo() -> Self {
        Self {
            writeback: crate::pool::Share::solo(writeback::SHAPE),
            locks: crate::pool::Share::solo(locks::SHAPE),
            courtesy: crate::pool::Share::solo(courtesy::SHAPE),
        }
    }
    /// The same pools with room for `cap` courtesy clients and no more.
    #[cfg(test)]
    pub(crate) fn with_courtesy_cap(self, cap: usize) -> Self {
        let shape = crate::pool::Shape {
            name: "courtesy_refused",
            total: cap,
            ceiling: cap,
            min_floor: cap,
        };
        Self {
            courtesy: crate::pool::Share::solo(shape),
            ..self
        }
    }
}

pub(crate) struct LockedRoot(File);

impl LockedRoot {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(
                (OFlags::DIRECTORY | OFlags::NOFOLLOW)
                    .bits()
                    .try_into()
                    .map_err(io::Error::other)?,
            )
            .open(path)?;
        // Cooperative exclusion on this host only. The launcher must fence
        // other writers before attaching persistent storage on another host.
        fs::flock(&file, fs::FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self(file))
    }
}

impl Volume {
    #[cfg(test)]
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        Self::build(path, 1, false)
    }
    /// A fixture export drawing on `shares` of pools its neighbours also use.
    #[cfg(test)]
    pub(crate) fn with_shares(path: &Path, shares: Shares) -> io::Result<Self> {
        Self::from_root(File::open(path)?, path, 1, false, shares)
    }
    #[cfg(test)]
    fn build(path: &Path, exports: usize, persistent: bool) -> io::Result<Self> {
        // Unit fixtures share a directory without serving it.
        Self::from_root(File::open(path)?, path, exports, persistent, Shares::solo())
    }
    fn from_root(
        file: File,
        path: &Path,
        exports: usize,
        persistent: bool,
        shares: Shares,
    ) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let max_file_size = attrs::max_file_size(&file)?;
        let key = Key::from(&metadata);
        if exports == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (recovery, catalog) = if persistent {
            let (index, catalog) = recovery::Index::load(path, &file, &metadata, exports)?;
            (Some(index), catalog)
        } else {
            (None, cache::Catalog::new(exports))
        };
        let (root_id, pseudo, identity_key) = match &recovery {
            Some(index) => (index.root.to_vec(), index.pseudo.to_vec(), index.key),
            None => (random::<8>()?.to_vec(), random::<16>()?.to_vec(), random()?),
        };
        // Fail before READY if the filesystem cannot validate cold identities.
        if !persistent {
            recovery::object_id(&identity_key, &file, &metadata)?;
        }
        let (verifier, epoch) = instance_epoch(path, recovery.as_ref())?;
        let change_seed = glidenfs_kernels::change::seed(epoch)
            .ok_or_else(|| io::Error::other("change attribute epochs exhausted"))?;
        let root = Arc::new(Node {
            key,
            kind: fs::FileType::Directory,
            detached: AtomicBool::new(false),
            anonymous: RwLock::default(),
            sync: Mutex::default(),
            pending: Mutex::default(),
            id: root_id,
            file,
            namespace: Mutex::new(None),
            generation: Mutex::new(change_seed),
        });
        let mut handles = Handles::new(exports, catalog);
        handles.by_id.insert(root.id.clone(), root.clone());
        handles.objects.insert(key, root.clone());
        Ok(Self {
            root,
            max_file_size,
            identity_key,
            open_limit: data::state_limit(exports),
            data_slots: data::Slots::new(handles.limit),
            grace: None,
            reclaimed: Mutex::default(),
            pseudo,
            handles: Mutex::new(handles),
            opens: Mutex::default(),
            locks: Mutex::default(),
            boot: random()?,
            stateids: std::sync::atomic::AtomicU64::new(0),
            catalog_repairs: std::sync::atomic::AtomicU64::new(0),
            //= rfc8881.txt#section-18.32.3
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            verifier,
            change_seed,
            recovery,
            writeback: writeback::Writeback::new(shares.writeback),
            lock_share: shares.locks,
            courtesy: courtesy::Table::new(shares.courtesy),
            refused: crate::server::Counter::new(),
        })
    }
    pub(crate) fn compound(&self, client: ClientId) -> Files<'_> {
        Files {
            volume: self,
            services: None,
            client,
            current: None,
            state: None,
            saved: None,
        }
    }
    fn metadata(file: &File) -> Result<Metadata> {
        let st = file.metadata()?;
        if fs::FileType::from_raw_mode(st.mode()) == fs::FileType::Unknown {
            return Err(WRONG_TYPE);
        }
        Ok(st)
    }
    fn pin(&self, file: File, source: cache::Source<'_>) -> Result<Arc<Node>> {
        let metadata = Self::metadata(&file)?;
        let key = Key::from(&metadata);
        if let Some(node) = lock(&self.handles)?.resident(key, &source)? {
            return Ok(node);
        }
        // Never enter the kernel for identity while holding the handle table.
        let id = recovery::object_id(&self.identity_key, &file, &metadata)?.to_vec();
        let mut handles = lock(&self.handles)?;
        if let Some(node) = handles.resident(key, &source)? {
            return Ok(node);
        }
        if id == self.pseudo || handles.by_id.contains_key(&id) {
            return Err(DELAY);
        }
        let node = Arc::new(Node {
            key,
            kind: fs::FileType::from_raw_mode(metadata.mode()),
            detached: AtomicBool::new(false),
            anonymous: RwLock::default(),
            sync: Mutex::default(),
            pending: Mutex::default(),
            id: id.clone(),
            file,
            namespace: Mutex::new(None),
            generation: Mutex::new(handles.catalog.change(&id).unwrap_or(self.change_seed)),
        });
        let retired = handles.admit(&node, &source)?;
        drop(handles);
        drop(retired);
        Ok(node)
    }
    fn open_child(&self, parent: &Node, name: &[u8]) -> Result<Arc<Node>> {
        self.pin(
            Self::child_descriptor(parent, name)?,
            cache::Source::Child(parent, name),
        )
    }
    // The export never crosses a mount point (RESOLVE_NO_XDEV). XDEV is not in
    // the LOOKUP, REMOVE or READDIR error lists (RFC 8881 §15.2), so the
    // refusal is reported as ACCESS, a listed status for all three.
    fn not_across_mounts(status: Status) -> Status {
        if status == XDEV { ACCESS } else { status }
    }
    fn child_descriptor(parent: &Node, name: &[u8]) -> Result<File> {
        let fd = fs::openat2(
            &parent.file,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )
        .map_err(|e| Self::not_across_mounts(Status::from(e)))?;
        Ok(fd.into())
    }
    fn retire(&self, node: &Arc<Node>) -> Result<()> {
        if !node.detached() {
            return Ok(());
        }
        let opens = lock(&self.opens)?;
        if opens.values().any(|o| Arc::ptr_eq(node, &o.node)) {
            return Ok(());
        }
        lock(&self.handles)?.forget(node);
        Ok(())
    }
    fn lookup(&self, id: &[u8]) -> Result<Arc<Node>> {
        // An impossible encoding differs from a valid handle whose object disappeared.
        if id.len() != CHILD_ID_BYTES && id.len() != self.root.id.len() {
            return Err(BADHANDLE);
        }
        if let Some(node) = self.pinned(id)? {
            self.contained(&node)?;
            return Ok(node);
        }
        self.resolve(id)
    }
    // A pinned descriptor is a capability that outlives the host moving its
    // object out of the export. Re-prove containment where a wire handle is
    // resolved: the object's current path (the kernel's live view of the
    // dentry chain, so a rename anywhere above it shows) must lie under the
    // export root's current path. A moved-out object is STALE (RFC 8881 4.2.2,
    // 15.1.6.2). Objects found by `resolve` descend from the root and need no
    // check. An unlinked-but-open object keeps its last path.
    fn contained(&self, node: &Node) -> Result<()> {
        use std::{ffi::CStr, io::Write, mem::MaybeUninit};
        if std::ptr::eq(node, &*self.root) {
            return Ok(());
        }
        // Stack buffers: no allocation on the PUTFH path. A path that fills
        // the buffer is treated as not contained (fail closed).
        fn live<'b>(n: &Node, buf: &'b mut [MaybeUninit<u8>; 4096]) -> Option<&'b [u8]> {
            let mut path = [0u8; 40];
            let mut w = &mut path[..39];
            write!(w, "/proc/self/fd/{}", n.file.as_raw_fd()).ok()?;
            let path = CStr::from_bytes_until_nul(&path).ok()?;
            let (got, _) = fs::readlinkat_raw(fs::CWD, path, buf).ok()?;
            (got.len() < 4096).then_some(&*got)
        }
        let (mut a, mut b) = ([MaybeUninit::uninit(); 4096], [MaybeUninit::uninit(); 4096]);
        let (Some(here), Some(root)) = (live(node, &mut a), live(&self.root, &mut b)) else {
            return Err(STALE);
        };
        let root = root.strip_suffix(b"/").unwrap_or(root);
        if here.len() > root.len() && here.starts_with(root) && here.get(root.len()) == Some(&b'/')
        {
            Ok(())
        } else {
            Err(STALE)
        }
    }
    fn pinned(&self, id: &[u8]) -> Result<Option<Arc<Node>>> {
        Ok(lock(&self.handles)?.by_id.get(id).cloned())
    }
}
#[derive(Clone)]
enum Handle {
    Pseudo,
    Real(Arc<Node>),
}
pub(crate) struct Files<'a> {
    /// The RPCSEC_GSS services an export accepts; `None` for AUTH_SYS.
    pub(crate) services: Option<glidenfs_kernels::admission::Services>,
    volume: &'a Volume,
    client: ClientId,
    current: Option<Handle>,
    state: Option<StateId>,
    saved: Option<(Handle, Option<StateId>)>,
}
const MAX_NAME: u32 = 255;

#[cfg(test)]
impl Files<'_> {
    // The client has sent its RECLAIM_COMPLETE; a repeat is not a failure here.
    fn reclaimed(&self) -> Result<()> {
        match self.volume.complete(self.client) {
            Err(crate::status::COMPLETE_ALREADY) => Ok(()),
            result => result,
        }
    }
}

/// A component4 as decoded: it has no XDR bound, so maxname and the name
/// rules are checked when the operation runs (RFC 8881 §14.2).
fn component(name: &[u8]) -> Result<&[u8]> {
    if name.len() > MAX_NAME as usize {
        return Err(NAMETOOLONG);
    }
    if name.is_empty() {
        return Err(INVAL);
    }
    if name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
        return Err(BADNAME);
    }
    Ok(name)
}
fn reopen(node: &Node, access: u32) -> Result<File> {
    match node.kind {
        fs::FileType::RegularFile => {}
        fs::FileType::Directory => return Err(ISDIR),
        fs::FileType::Symlink => return Err(SYMLINK),
        _ => return Err(WRONG_TYPE),
    }
    reopen_file(&node.file, access)
}
fn reopen_file(file: &File, access: u32) -> Result<File> {
    // The path is formed solely from our still-live descriptor to a regular
    // file. Reopening this descriptor preserves identity across renames.
    let name = format!("/proc/self/fd/{}", file.as_raw_fd());
    Ok(OpenOptions::new()
        .read(access & 1 != 0)
        .write(access & 2 != 0)
        .open(name)?)
}
fn change_info(out: &mut Output, before: u64, after: u64) {
    out.word(1);
    out.quad(before);
    out.quad(after);
}
impl Files<'_> {
    pub(crate) fn has_handle(&self) -> bool {
        self.current.is_some()
    }
    fn handle(&self) -> Result<&Handle> {
        self.current.as_ref().ok_or(NO_FH)
    }
    fn node(&self) -> Result<Arc<Node>> {
        match self.handle()? {
            Handle::Real(n) => Ok(n.clone()),
            Handle::Pseudo => Err(ROFS),
        }
    }
    // The pseudo-root holds no open, so a stateid presented there matches
    // no table entry for the current filehandle: BAD_STATEID (RFC 8881
    // 8.2.4), not the ROFS that node() gives for namespace operations.
    fn stateid_node(&self) -> Result<Arc<Node>> {
        match self.handle()? {
            Handle::Real(n) => Ok(n.clone()),
            Handle::Pseudo => Err(BAD_STATE),
        }
    }
    fn set(&mut self, h: Handle) {
        self.current = Some(h);
        self.state = None;
    }
    fn child(&self, name: &[u8]) -> Result<Arc<Node>> {
        match self.handle()? {
            Handle::Pseudo if name == b"v000" => Ok(self.volume.root.clone()),
            Handle::Pseudo => Err(NOENT),
            Handle::Real(parent) => {
                parent.directory_or(NOTDIR)?;
                let _guard = lock(&parent.namespace)?;
                self.volume.open_child(parent, name)
            }
        }
    }
    fn parent(&self) -> Result<Handle> {
        let Handle::Real(dir) = self.handle()? else {
            return Err(NOENT);
        };
        if Arc::ptr_eq(dir, &self.volume.root) {
            return Ok(Handle::Pseudo);
        }
        let meta = dir.file.metadata()?;
        if meta.is_symlink() {
            return Err(SYMLINK);
        }
        if !meta.is_dir() {
            return Err(NOTDIR);
        }
        if meta.nlink() == 0 {
            return Err(STALE);
        }
        // A directory the host moved out of the export has no parent inside
        // it: STALE (RFC 8881 §15.1.2.7), never the retryable DELAY that
        // `cold_parent` answers for a parent it cannot match.
        self.volume.contained(dir)?;
        // Never add authority via "..". Match the observed parent against
        // a live capability or a verified descent through the catalog.
        let parent = File::from(fs::openat2(
            &dir.file,
            c"..",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )?);
        let key = Key::from(&parent.metadata()?);
        self.volume.cold_parent(dir, key).map(Handle::Real)
    }
    fn restore_fh(&mut self) -> Result<()> {
        let (handle, state) = self.saved.clone().ok_or(NO_FH)?;
        // A saved object removed later in the COMPOUND is STALE at its
        // next use (RFC 8881 §15.1.2.7); one still held by an OPEN is
        // kept in the handle table and remains usable.
        if let Handle::Real(node) = &handle
            && node.detached()
            && !self
                .volume
                .pinned(&node.id)?
                .is_some_and(|live| Arc::ptr_eq(&live, node))
        {
            return Err(STALE);
        }
        self.current = Some(handle);
        self.state = state;
        Ok(())
    }
    fn secinfo(&mut self, op: &Secinfo<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        match *op {
            Secinfo::Name(name) => {
                let name = component(name)?;
                match self.handle()? {
                    Handle::Real(dir) => {
                        Volume::metadata(&Volume::child_descriptor(dir, name)?)?;
                    }
                    Handle::Pseudo if name == b"v000" => {}
                    Handle::Pseudo => return Err(NOENT),
                }
            }
            Secinfo::CurrentFh => {
                self.handle()?;
            }
            Secinfo::Parent => {
                // §15.2 permits SYMLINK for LOOKUPP but only
                // NOTDIR for this SECINFO_NO_NAME type error.
                if matches!(self.handle()?, Handle::Real(dir) if dir.kind == fs::FileType::Symlink)
                {
                    return Err(NOTDIR);
                }
                self.parent()?;
            }
        }
        if let Some(services) = self.services {
            // RFC 8881 §18.29, Kerberos V5, default QOP: one entry
            // for each service the export accepts (§2.6.3.1.1.5).
            use glidenfs_kernels::admission::{INTEGRITY, NONE, PRIVACY};
            let accepted: Vec<u32> = [NONE, INTEGRITY, PRIVACY]
                .into_iter()
                .filter(|service| services.accepts(*service))
                .collect();
            budget.check(4 + 28 * accepted.len())?;
            // discard: TryFromIntError carries no information; the size is the caller's
            out.word(u32::try_from(accepted.len()).map_err(|_| BAD_XDR)?);
            for service in accepted {
                out.word(6);
                out.opaque(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2])?;
                out.words(&[0, service]);
            }
        } else {
            out.words(&[1, 1]);
        }
        self.current = None;
        self.state = None;
        Ok(())
    }
    fn readlink(&self, out: &mut Output) -> Result<()> {
        // RFC 8881 §18.24.4: anything but a symlink is WRONG_TYPE.
        let Handle::Real(node) = self.handle()? else {
            return Err(WRONG_TYPE);
        };
        if node.kind != fs::FileType::Symlink {
            return Err(WRONG_TYPE);
        }
        out.opaque(fs::readlinkat(&node.file, "", Vec::new())?.as_bytes())?;
        Ok(())
    }
    /// Run one decoded operation on the current filehandle.
    pub(crate) fn execute(&mut self, op: &Op<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        let code = op.code();
        // Leave state release and exact replay available after storage loss.
        if matches!(code, 11 | 13 | 25 | 28 | 29 | 34 | 38) {
            self.volume.ordinary_io()?;
        } else if code == 6 {
            self.volume.recovery_ready()?;
        }
        if matches!(code, 5 | 6 | 11 | 25 | 28 | 29 | 34 | 38) {
            self.volume.writeback.ready()?;
        }
        match op {
            Op::PutPubFh | Op::PutRootFh => self.set(Handle::Pseudo),
            Op::PutFh(id) => {
                self.set(if *id == self.volume.pseudo {
                    Handle::Pseudo
                } else {
                    Handle::Real(self.volume.lookup(id)?)
                });
            }
            Op::SaveFh => self.saved = Some((self.handle()?.clone(), self.state)),
            Op::RestoreFh => self.restore_fh()?,
            Op::Lookup(name) => self.set(Handle::Real(self.child(component(name)?)?)),
            Op::LookupP => self.set(self.parent()?),
            Op::Secinfo(secinfo) => self.secinfo(secinfo, out, budget)?,
            Op::GetFh => out.opaque(match self.handle()? {
                Handle::Pseudo => &self.volume.pseudo,
                Handle::Real(n) => &n.id,
            })?,
            Op::Create(args) => self.create(args, out, budget)?,
            Op::Link(name) => self.link(name, out, budget)?,
            Op::ReadLink => self.readlink(out)?,
            Op::Rename { old, new } => self.rename((old, new), out, budget)?,
            Op::Setattr(args) => self.setattrs(args, out, budget)?,
            Op::Lock(args) | Op::Lockt(args) => self.locks(args, out, budget)?,
            Op::Locku(args) => self.unlock(args, out, budget)?,
            Op::FreeStateid(id) => self.free_lock_stateid(*id, budget)?,
            Op::Getattr(bits) => self.attrs(*bits, out)?,
            Op::Verify(args) => self.verify(args, out)?,
            Op::Readdir(args) => self.list(args, out, budget)?,
            Op::Access(requested) => out.words(&self.handle()?.access(*requested)?),
            Op::OpenDowngrade(args) => self.downgrade(args, out, budget)?,
            Op::TestStateid(ids) => self.test_stateids(ids, out)?,
            Op::Close(id) => self.close(*id, out, budget)?,
            Op::Write(args) => self.write(args, out, budget)?,
            Op::Read(args) => self.read(args, out, budget)?,
            Op::Commit => self.commit(out, budget)?,
            Op::Remove(name) => self.remove(name, out, budget)?,
            _ => return Err(NOTSUPP),
        }
        Ok(())
    }
}
