//! Each authority holds a pinned volume directory. No client-supplied absolute
//! paths, process working-directory changes or path concatenation during lookup.
use crate::{
    nfs::Budget,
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
mod attrs;
mod cache;
mod creation;
mod data;
mod durable;
mod epoch;
mod grace;
mod snapshot;
use creation::Creation;
#[cfg(test)]
mod gaps;
mod locks;
mod namespace;
#[cfg(test)]
mod namespace_gaps;
mod recovery;
mod state;
#[cfg(test)]
mod state_gaps;
#[cfg(test)]
mod stateid_matrix;
mod storage;
mod writeback;
use state::{Grants, Other, StateId};
const BAD_STATE: Status = Status(10025);
const NO_FH: Status = Status(10020);
const NOTSUPP: Status = Status(10004);
const NO_GRACE: Status = Status(10033);
const INVAL: Status = Status(22);
const DELAY: Status = Status(10008);
const NOENT: Status = Status(2);
const STALE: Status = Status(70);
const WRONG_TYPE: Status = Status(10083);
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
            fs::FileType::Symlink => Err(Status(10029)),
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
        op()?;
        *generation = generation.wrapping_add(1);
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
    op()?;
    for mut guard in guards {
        *guard = guard.wrapping_add(1);
    }
    Ok(())
}

// Unpinned READDIR entries and newly pinned handles start with the same
// seed. Once pinned, mutations advance the generation even within one tick.
fn seed_change(m: &Metadata) -> u64 {
    u64::try_from(m.ctime())
        .unwrap_or_default()
        .wrapping_mul(1_000_000_000)
        .wrapping_add(u64::try_from(m.ctime_nsec()).unwrap_or_default())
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
    // Source of unique stateid "other" values (see StateId::new).
    boot: [u8; 4],
    stateids: std::sync::atomic::AtomicU64,
    writeback: writeback::Writeback,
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
    pub fn new(path: &Path) -> io::Result<Self> {
        Self::build(path, 1, false)
    }
    #[cfg(test)]
    fn build(path: &Path, exports: usize, persistent: bool) -> io::Result<Self> {
        // Unit fixtures share a directory without serving it.
        Self::from_root(File::open(path)?, path, exports, persistent)
    }
    fn from_root(file: File, path: &Path, exports: usize, persistent: bool) -> io::Result<Self> {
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
            generation: Mutex::new(seed_change(&metadata)),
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
            //= rfc8881.txt#section-18.32.3
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            verifier: match &recovery {
                Some(index) => epoch::reserve(
                    path.parent().ok_or(io::ErrorKind::InvalidInput)?,
                    &index.key,
                    &index.root,
                )?,
                None => random()?,
            },
            recovery,
            writeback: writeback::Writeback::default(),
        })
    }
    pub fn compound(&self, client: ClientId) -> Files<'_> {
        Files {
            volume: self,
            integrity: false,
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
            generation: Mutex::new(
                handles
                    .catalog
                    .change(&id)
                    .unwrap_or_else(|| seed_change(&metadata)),
            ),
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
    fn child_descriptor(parent: &Node, name: &[u8]) -> Result<File> {
        let fd = fs::openat2(
            &parent.file,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )
        // The export never crosses a mount point (RESOLVE_NO_XDEV). XDEV is
        // not in the LOOKUP, REMOVE or READDIR error lists (RFC 8881 §15.2), so
        // the refusal is reported as ACCESS, a listed status for all three.
        .map_err(|e| {
            if e == rustix::io::Errno::XDEV {
                Status(13)
            } else {
                Status::from(e)
            }
        })?;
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
            return Err(Status(10001));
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
    pub(crate) integrity: bool,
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
            Err(Status(10054)) => Ok(()),
            result => result,
        }
    }
}

fn component<'a>(x: &mut Input<'a>) -> Result<&'a [u8]> {
    // component4 has no XDR bound. Check maxname only after decoding.
    let name = x.opaque(usize::MAX)?;
    if name.len() > MAX_NAME as usize {
        return Err(Status(63));
    }
    if name.is_empty() {
        return Err(INVAL);
    }
    if name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
        return Err(Status(10041));
    }
    Ok(name)
}
fn reopen(node: &Node, access: u32) -> Result<File> {
    match node.kind {
        fs::FileType::RegularFile => {}
        fs::FileType::Directory => return Err(Status(21)),
        fs::FileType::Symlink => return Err(Status(10029)),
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
    pub fn has_handle(&self) -> bool {
        self.current.is_some()
    }
    fn handle(&self) -> Result<&Handle> {
        self.current.as_ref().ok_or(NO_FH)
    }
    fn node(&self) -> Result<Arc<Node>> {
        match self.handle()? {
            Handle::Real(n) => Ok(n.clone()),
            Handle::Pseudo => Err(Status(30)),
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
                parent.directory_or(Status(20))?;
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
            return Err(Status(10029));
        }
        if !meta.is_dir() {
            return Err(Status(20));
        }
        if meta.nlink() == 0 {
            return Err(STALE);
        }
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
    pub fn operation(
        &mut self,
        op: u32,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        // Leave state release and exact replay available after storage loss.
        if matches!(op, 11 | 13 | 25 | 28 | 29 | 34 | 38) {
            self.volume.ordinary_io()?;
        } else if op == 6 {
            self.volume.recovery_ready()?;
        }
        if matches!(op, 5 | 6 | 11 | 25 | 28 | 29 | 34 | 38) {
            self.volume.writeback.ready()?;
        }
        match op {
            24 | 23 => self.set(Handle::Pseudo),
            22 => {
                let id = x.opaque(128)?;
                self.set(if id == self.volume.pseudo {
                    Handle::Pseudo
                } else {
                    Handle::Real(self.volume.lookup(id)?)
                });
            }
            32 => self.saved = Some((self.handle()?.clone(), self.state)),
            31 => {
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
            }
            15 => self.set(Handle::Real(self.child(component(x)?)?)),
            16 => self.set(self.parent()?),
            33 | 52 => {
                if op == 33 {
                    let name = component(x)?;
                    match self.handle()? {
                        Handle::Real(dir) => {
                            Volume::metadata(&Volume::child_descriptor(dir, name)?)?;
                        }
                        Handle::Pseudo if name == b"v000" => {}
                        Handle::Pseudo => return Err(NOENT),
                    }
                } else {
                    match x.word()? {
                        0 => {
                            self.handle()?;
                        }
                        1 => {
                            // §15.2 permits SYMLINK for LOOKUPP but only
                            // NOTDIR for this SECINFO_NO_NAME type error.
                            if matches!(self.handle()?, Handle::Real(dir) if dir.kind == fs::FileType::Symlink)
                            {
                                return Err(Status(20));
                            }
                            self.parent()?;
                        }
                        // secinfo_style4 is an XDR enum (RFC 8881 §18.45.1).
                        _ => return Err(BAD_XDR),
                    }
                }
                if self.integrity {
                    // RFC 8881 §18.29, Kerberos V5, default QOP, integrity.
                    budget.check(x, 32)?;
                    out.words(&[1, 6]);
                    out.opaque(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2])?;
                    out.words(&[0, 2]);
                } else {
                    out.words(&[1, 1]);
                }
                self.current = None;
                self.state = None;
            }
            10 => out.opaque(match self.handle()? {
                Handle::Pseudo => &self.volume.pseudo,
                Handle::Real(n) => &n.id,
            })?,
            6 => self.create(x, out, budget)?,
            11 => self.link(x, out, budget)?,
            27 => {
                // RFC 8881 §18.24.4: anything but a symlink is WRONG_TYPE.
                let Handle::Real(node) = self.handle()? else {
                    return Err(WRONG_TYPE);
                };
                if node.kind != fs::FileType::Symlink {
                    return Err(WRONG_TYPE);
                }
                out.opaque(fs::readlinkat(&node.file, "", Vec::new())?.as_bytes())?;
            }
            29 => self.rename(x, out, budget)?,
            34 => self.setattrs(x, out, budget)?,
            12..=14 | 45 => self.locks(op, x, out, budget)?,
            9 => self.attrs(x, out)?,
            17 | 37 => self.verify(op, x, out)?,
            26 => self.list(x, out, budget)?,
            3 => {
                let requested = x.word()?;
                out.words(&self.handle()?.access(requested)?);
            }
            21 => self.downgrade(x, out, budget)?,
            55 => self.test_stateids(x, out)?,
            4 => self.close(x, out, budget)?,
            38 => self.write(x, out, budget)?,
            25 => self.read(x, out, budget)?,
            5 => self.commit(x, out, budget)?,
            28 => {
                let name = component(x)?;
                budget.check(x, 20)?;
                let dir = self.node()?;
                let _guard = lock(&dir.namespace)?;
                let before = dir.change()?;
                let child = self.volume.open_child(&dir, name)?;
                let parent = dir.directory()?;
                let barrier = child.barrier(&self.volume.writeback)?;
                mutate_namespace([&dir, &child], || {
                    child.remove_link(|directory| {
                        let flags = if directory {
                            AtFlags::REMOVEDIR
                        } else {
                            AtFlags::empty()
                        };
                        fs::unlinkat(&dir.file, name, flags)
                    })?;
                    lock(&self.volume.handles)?
                        .catalog
                        .unlink(&child, &dir, name)
                })?;
                drop(barrier);
                self.volume.retire(&child)?;
                self.volume.writeback.sync(&parent)?;
                change_info(out, before, dir.change()?);
            }
            _ => return Err(NOTSUPP),
        }
        Ok(())
    }
    pub(crate) fn open(
        &mut self,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        self.volume.writeback.ready()?;
        x.word()?;
        let requested = x.word()?;
        let access = requested & 3;
        let want = requested & 0xff00;
        if requested & !0x3ff03 != 0 || want > 0x500 {
            return Err(INVAL);
        }
        let deny = x.word()?;
        let mut shares = Scan::new(Modes { access, deny }).ok_or(INVAL)?;
        x.quad()?;
        let owner = x.opaque(1024)?;
        let (create, mut attrs) = Creation::decode(x)?;
        let claim = x.word()?;
        // open_claim_type4 is an XDR enum 0..=6 (RFC 8881 §18.16.1); a
        // discriminant outside it is a decode error, before any state gate.
        if claim > 6 {
            return Err(BAD_XDR);
        }
        // RFC 8881 18.16.3: CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH are
        // valid during and after grace, so RECLAIM_COMPLETE state never
        // gates them. No delegation is ever granted, so the stateid they
        // present designates nothing.
        if matches!(claim, 2 | 5) {
            StateId::decode(x)?;
            if claim == 2 {
                component(x)?;
            }
            return Err(BAD_STATE);
        }
        if claim > 6 {
            // open_claim_type4 is an XDR enum.
            return Err(BAD_XDR);
        }
        let grant = self.volume.grant(self.client, claim == 1)?;
        // RFC 8881 18.16.3 lets a server decline CLAIM_DELEGATE_PREV and
        // CLAIM_DELEG_PREV_FH, and 15.2 omits NOTSUPP from OPEN. This server
        // never grants a delegation and CREATE_SESSION purges the previous
        // incarnation's state, so the client "has no current role in
        // reclaiming" one (15.1.9.3): NO_GRACE, after the GRACE gate above.
        if matches!(claim, 3 | 6) {
            if claim == 3 {
                component(x)?;
            }
            return Err(NO_GRACE);
        }
        // 18.16.3: OPEN4_CREATE names the file, so the claim must carry a
        // name: CLAIM_NULL (or a delegation claim). CLAIM_PREVIOUS and
        // CLAIM_FH carry none, so a create with them is INVAL.
        if matches!(claim, 1 | 4) && !matches!(create, Creation::Existing) {
            return Err(INVAL);
        }
        if claim == 1 {
            // open_delegation_type4 is an XDR enum (RFC 4506 4.3): NONE, READ,
            // WRITE, NONE_EXT. No delegation is ever granted, so claiming one
            // is a reclaim that could not have existed (RFC 8881 15.1.9.4).
            match x.word()? {
                0 => {}
                1..=3 => return Err(Status(10034)),
                _ => return Err(BAD_XDR),
            }
        }
        let parent = self.node()?;
        let _guard = lock(&parent.namespace)?;
        let before = parent.change()?;
        let mut publish = None;
        let mut sync_parent = None;
        let current = match claim {
            0 => {
                let name = component(x)?;
                match self.volume.open_child(&parent, name) {
                    Ok(node) => {
                        create.existing(&node, &mut attrs)?;
                        if matches!(create, Creation::Exclusive(_)) {
                            sync_parent = Some(parent.directory()?);
                        }
                        Some(node)
                    }
                    Err(NOENT) if !matches!(create, Creation::Existing) => {
                        sync_parent = Some(parent.directory()?);
                        publish = Some(name);
                        None
                    }
                    Err(e) => return Err(e),
                }
            }
            1 | 4 => Some(parent.clone()),
            // Delegation claims and out-of-range values returned above.
            _ => return Err(BAD_XDR),
        };
        // Preflight the reply before staging or changing a file.
        budget.open(x, attrs.bits, requested)?;
        attrs.check_size(self.volume.max_file_size)?;
        let mut fresh = match &current {
            Some(node) => reopen(node, access)?,
            None => create.stage(&parent, &attrs, access, &self.volume.writeback)?,
        };
        // Serialize new denies and truncation with outstanding anonymous
        // I/O, including through hard links. Do not wait with the parent
        // directory locked. A newly staged file has no other users.
        let _exclusive = match &current {
            Some(node) if deny != 0 || attrs.size.is_some() => {
                Some(node.anonymous.try_write().map_err(|e| match e {
                    TryLockError::WouldBlock => Status(10008), // DELAY
                    TryLockError::Poisoned(_) => Status(10006),
                })?)
            }
            _ => None,
        };
        let mut opens = lock(&self.volume.opens)?;
        // A CLAIM_FH compound can hold an Arc across final retirement.
        if let Some(node) = &current
            && node.detached()
            && !Arc::ptr_eq(node, &self.volume.pinned(&node.id)?.ok_or(STALE)?)
        {
            return Err(STALE);
        }
        let mut grants = Grants::default();
        grants.add(access, deny);
        let mut upgrade = None;
        // A union of the requested and previous modes can only be the
        // original request or READ|WRITE. Collect both in the deny scan.
        let mut requested_fd = None;
        let mut both_fd = None;
        //= rfc8881.txt#section-9.7
        //# file_state used in the algorithm includes bits that reflect all
        //# current opens, including those for the open-owner making the new OPEN request.
        for other in opens
            .values()
            .filter(|o| current.as_ref().is_some_and(|n| Arc::ptr_eq(n, &o.node)))
        {
            let same = other.client == self.client && other.owner == owner;
            let held = Modes {
                access: other.access,
                deny: other.deny,
            };
            if !shares.add(held, same) {
                // A reclaim that collides with another reclaimed share is
                // RECLAIM_CONFLICT (RFC 8881 15.1.9.5), as for LOCK.
                return Err(Status(if claim == 1 { 10035 } else { 10015 }));
            }
            if other.access == access {
                requested_fd = Some(&other.fd);
            }
            if other.access == 3 {
                both_fd = Some(&other.fd);
            }
            if same {
                upgrade = Some((other.id.next(), &other.fd));
                grants = other.grants;
                grants.add(access, deny);
            }
        }
        // Only reopen for an upgrade after every reservation has passed.
        let granted = shares.granted();
        if granted.access != access {
            fresh = reopen(current.as_ref().ok_or(BAD_STATE)?, granted.access)?;
        }
        let Modes { access, deny } = granted;
        let (state, replacing) = if let Some((next, old)) = upgrade {
            (next, Some(old))
        } else {
            let fresh = self.volume.fresh_stateid()?;
            if opens.len() >= self.volume.open_limit {
                return Err(DELAY);
            }
            (fresh, None)
        };
        let fd = self.volume.data_slots.retain(
            fresh,
            if access == 3 { both_fd } else { requested_fd },
            replacing,
        )?;
        let (node, after) = grace::Grant::install(grant, || {
            let node = if let Some(node) = &current {
                if let Some(size) = attrs.size {
                    let _barrier = node.barrier(&self.volume.writeback)?;
                    node.modify(|| fd.set_len(size))?;
                    self.volume.writeback.sync(&fd)?;
                }
                node.clone()
            } else {
                let name = publish.ok_or(INVAL)?;
                let node = self.volume.pin(fd.try_clone()?, cache::Source::Staged)?;
                let staged = format!("/proc/self/fd/{}", fd.as_raw_fd());
                if let Err(e) = self.volume.publish(&parent, name, || {
                    mutate_namespace([&parent, &node], || {
                        fs::linkat(fs::CWD, staged, &parent.file, name, AtFlags::SYMLINK_FOLLOW)?;
                        self.volume.remember(&node, &parent, name)
                    })
                }) {
                    node.detached.store(true, Ordering::Release);
                    drop(opens);
                    self.volume.retire(&node)?;
                    return Err(e);
                }
                node
            };
            if let Some(dir) = sync_parent {
                self.volume.writeback.sync(&dir)?;
            }
            let after = parent.change()?;
            opens.insert(
                state.other,
                Open {
                    id: state,
                    grants,
                    owner: owner.to_vec(),
                    client: self.client,
                    node: node.clone(),
                    fd,
                    access,
                    deny,
                },
            );
            Ok((node, after))
        })?;
        self.set(Handle::Real(node));
        self.state = Some(state);
        state.encode(out);
        change_info(out, before, after);
        // LOCKTYPE_POSIX only: nothing sends CB_NOTIFY_LOCK, so MAY_NOTIFY_LOCK
        // (0x20) would promise a callback that never comes (§18.16.3).
        out.word(0x04);
        attrs::bitmap(out, attrs.bits)?;
        match want {
            0 if requested & 0x30000 == 0 => out.word(0),
            0x400 => out.words(&[3, 0]), // WND4_NOT_WANTED
            0x500 => out.words(&[3, 7]), // WND4_CANCELLED
            _ => out.words(&[3, 3]),     // WND4_NOT_SUPP_FTYPE
        }
        Ok(())
    }
    fn fd(&self, x: &mut Input<'_>, access: u32) -> Result<IoFile<'_>> {
        // The pseudo-root is a directory: READ, WRITE and size SETATTR have no
        // ROFS arm for it (RFC 8881 §§18.22.3, 18.32.4, 18.30.4).
        let Handle::Real(node) = self.handle()? else {
            return Err(Status(21));
        };
        let id = self.stateid(x, false)?;
        if (id.seq == 0 && id.other.0 == [0; 12])
            || (id.seq == u32::MAX && id.other.0 == [0xff; 12])
        {
            // No bypass for all-ones READ. Keep the share check valid until
            // this anonymous operation finishes, including size SETATTR.
            let shares = node.anonymous.read().map_err(|_| Status(10006))?;
            if lock(&self.volume.opens)?
                .values()
                .any(|o| Arc::ptr_eq(&o.node, node) && o.deny & access != 0)
            {
                return Err(Status(10012));
            }
            return Ok(IoFile::Anonymous {
                file: reopen(node, access)?,
                _shares: shares,
            });
        }
        let opens = lock(&self.volume.opens)?;
        let (open, current) = match opens.get(&id.other) {
            Some(o) => (o, o.id),
            None => {
                let (key, state) = self.lock_entry(id)?;
                (opens.get(&key).ok_or(BAD_STATE)?, state)
            }
        };
        if open.client != self.client || !Arc::ptr_eq(node, &open.node) {
            return Err(BAD_STATE);
        }
        id.check(current)?;
        if open.access & access == 0 {
            return Err(Status(10038));
        }
        Ok(IoFile::Open(open.fd.clone()))
    }
    fn close(&mut self, x: &mut Input<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        x.word()?;
        let state = self.stateid(x, true)?;
        let node = self.stateid_node()?;
        let mut opens = lock(&self.volume.opens)?;
        let open = opens.get(&state.other).ok_or(BAD_STATE)?;
        if open.client != self.client || !Arc::ptr_eq(&node, &open.node) {
            return Err(BAD_STATE);
        }
        state.check(open.id)?;
        budget.check(x, 16)?;
        // Take every fallible guard before changing state, so CLOSE either
        // releases everything or returns an error with all state intact
        // (RFC 8881 18.2.4) and a retry reaches the same outcome.
        let mut locks = lock(&self.volume.locks)?;
        let mut handles = if node.detached() {
            Some(lock(&self.volume.handles)?)
        } else {
            None
        };
        locks::Owner::release(&mut locks, &state.other);
        opens.remove(&state.other);
        self.state = None;
        if let Some(handles) = handles.as_mut()
            && !opens.values().any(|o| Arc::ptr_eq(&node, &o.node))
        {
            handles.forget(&node);
        }
        out.words(&[u32::MAX, 0, 0, 0]);
        Ok(())
    }
    fn read(&self, x: &mut Input<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        let fd = self.fd(x, 1)?;
        let offset = x.quad()?;
        let request = x.word()? as usize;
        let count = request
            .min(65536)
            .min(budget.available(x).saturating_sub(8) & !3);
        // An empty read at EOF is valid. A short read before EOF must
        // leave enough space to make progress on the next request.
        if count == 0 && request != 0 && offset < fd.metadata()?.len() {
            budget.check(x, 12)?;
        }
        let pos = out.0.len();
        out.words(&[0, 0]);
        let start = out.0.len();
        out.0.resize(start + count, 0);
        // An offset above i64::MAX is past any file: pread would reject it
        // as negative. RFC 8881 18.22.3 answers OK, no data, eof TRUE.
        let n = if i64::try_from(offset).is_ok() {
            fd.read_at(out.0.get_mut(start..).ok_or(BAD_XDR)?, offset)?
        } else {
            0
        };
        out.0.resize(start + n.next_multiple_of(4), 0);
        let eof = offset.saturating_add(n as u64) >= fd.metadata()?.len();
        out.patch(pos, u32::from(eof))?;
        out.patch(pos + 4, u32::try_from(n).map_err(|_| BAD_XDR)?)?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_limits_apply_after_xdr_decoding() -> Result<()> {
        let mut args = Output::default();
        args.opaque(&[b'a'; 255])?;
        assert_eq!(component(&mut Input(&args.0))?, &[b'a'; 255]);
        args.0.clear();
        args.opaque(&[b'a'; 256])?;
        assert_eq!(component(&mut Input(&args.0)), Err(Status(63)));
        args.0.pop();
        assert_eq!(component(&mut Input(&args.0)), Err(crate::xdr::BAD_XDR));
        Ok(())
    }

    fn trial_open(root: &Path, how: u32, verifier: u64, size: u64) -> Result<()> {
        trial_access(root, how, verifier, size, 3)
    }

    fn trial_access(root: &Path, how: u32, verifier: u64, size: u64, access: u32) -> Result<()> {
        // Fresh tables on every call, independent of the original session.
        let vol = Volume::new(root)?;
        let mut files = vol.compound(ClientId(11));
        files.set(Handle::Real(vol.root.clone()));
        let mut args = Output::default();
        args.words(&[0, access, 0, 0, 11]);
        args.opaque(b"owner")?;
        args.words(&[1, how]);
        if how >= 2 {
            args.quad(verifier);
        }
        if how != 2 {
            args.words(&[2, 16, 2, 12]);
            args.quad(size);
            args.word(0o600);
        }
        args.word(0);
        args.opaque(b"item")?;
        files.reclaimed()?;
        files.open(
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    }

    #[test]
    fn exclusive_retry_after_revoking_read_and_reopening_volume() -> Result<()> {
        for how in [2, 3] {
            let root = std::env::temp_dir().join(format!(
                "glidenfs-write-only-{:x}",
                u64::from_be_bytes(random()?)
            ));
            std::fs::create_dir(&root)?;
            let run = || -> Result<()> {
                trial_access(&root, how, 88, 0, 2)?;
                let path = root.join("item");
                std::fs::write(&path, b"do not truncate")?;
                let file = File::open(&path)?;
                fs::fchmod(&file, Mode::WUSR)?;
                trial_access(&root, how, 88, 0, 2)?;
                assert_eq!(trial_access(&root, how, 89, 0, 2), Err(Status(17)));
                assert_eq!(std::fs::metadata(&path)?.mode() & 0o777, 0o200);
                if !rustix::process::geteuid().is_root() {
                    assert_eq!(trial_access(&root, how, 88, 0, 1), Err(Status(13)));
                }
                fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
                assert_eq!(std::fs::read(&path)?, b"do not truncate");
                Ok(())
            };
            let result = run();
            std::fs::remove_dir_all(&root)?;
            result?;
        }
        Ok(())
    }

    #[test]
    fn exclusive_retry_after_reopening_volume() -> Result<()> {
        for how in [2, 3] {
            let path = std::env::temp_dir()
                .join(format!("glidenfs-excl-{:x}", u64::from_be_bytes(random()?)));
            std::fs::create_dir(&path)?;
            let run = || -> Result<()> {
                trial_open(&path, how, 88, 0)?;
                std::fs::write(path.join("item"), b"original bytes")?;
                trial_open(&path, how, 88, 0)?;
                assert_eq!(trial_open(&path, how, 89, 0), Err(Status(17)));
                assert_eq!(trial_open(&path, 1, 0, 0), Err(Status(17)));
                trial_open(&path, 0, 0, 7)?;
                assert_eq!(std::fs::read(path.join("item"))?, b"original bytes");
                trial_open(&path, 0, 0, 0)?;
                assert_eq!(std::fs::metadata(path.join("item"))?.len(), 0);
                Ok(())
            };
            let result = run();
            std::fs::remove_dir_all(path)?;
            result?;
        }
        Ok(())
    }

    #[test]
    fn putfh_rejects_impossible_handle_lengths() -> Result<()> {
        let volume = Volume::new(&std::env::temp_dir())?;
        let mut files = volume.compound(ClientId(11));
        let mut put = |id: &[u8]| -> Result<()> {
            let mut args = Output::default();
            args.opaque(id)?;
            files.operation(
                22,
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )
        };
        for len in [0, 3, 7, 9, 15, 17, 128] {
            assert_eq!(put(&vec![0; len]), Err(Status(10001)));
        }
        put(&volume.pseudo)?;
        put(&volume.root.id)?;
        Ok(())
    }

    #[test]
    fn name_is_one_component() {
        assert_eq!(component(&mut Input(&[0; 4])), Err(INVAL));
        for name in [b"..".as_slice(), b".", b"/", b"other/path", b"x\0y"] {
            let mut wire = Output::default();
            assert!(wire.opaque(name).is_ok());
            assert_eq!(component(&mut Input(&wire.0)), Err(Status(10041)));
        }
    }

    #[test]
    fn rapid_mutations_advance_change_even_within_one_clock_tick() -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "glidenfs-change-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&path)?;
        let volume = Volume::new(&path)?;
        std::fs::write(path.join("a"), b"1")?;
        let file = volume.open_child(&volume.root, b"a")?;
        let mut ops = volume.compound(crate::session::ClientId(1));
        let mut out = Output::default();
        let mut names = [b"a", b"b"];
        for i in 0..32 {
            ops.current = Some(crate::volume::Handle::Real(file.clone()));
            let before = file.change()?;
            let mut write = Output::default();
            write.words(&[0; 7]);
            write.opaque(&[i])?;
            ops.operation(38, &mut Input(&write.0), &mut out, Budget::UNLIMITED)?;
            assert_ne!(before, file.change()?);
            ops.current = Some(crate::volume::Handle::Real(volume.root.clone()));
            ops.operation(32, &mut Input(&[]), &mut out, Budget::UNLIMITED)?;
            let before = volume.root.change()?;
            let mut args = Output::default();
            for name in names {
                args.opaque(name)?;
            }
            ops.operation(29, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
            assert_ne!(before, volume.root.change()?);
            names.reverse();
        }
        std::fs::remove_dir_all(path)?;
        Ok(())
    }
    #[test]
    fn parent_follows_rename_and_stops_at_export_root() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-parent-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            std::fs::create_dir(root.join("a"))?;
            std::fs::create_dir(root.join("b"))?;
            std::fs::create_dir(root.join("a/kid"))?;
            let volume = Volume::new(&root)?;
            let mut ops = volume.compound(ClientId(1));
            let a = volume.open_child(&volume.root, b"a")?;
            let b = volume.open_child(&volume.root, b"b")?;
            let kid = volume.open_child(&a, b"kid")?;
            std::os::unix::fs::symlink("a/kid", root.join("link"))?;
            ops.set(Handle::Real(volume.open_child(&volume.root, b"link")?));
            assert_eq!(ops.parent().err(), Some(Status(10029)));
            assert_eq!(
                ops.operation(
                    52,
                    &mut Input(&1u32.to_be_bytes()),
                    &mut Output::default(),
                    Budget::UNLIMITED,
                ),
                Err(Status(20))
            );
            ops.set(Handle::Real(kid.clone()));
            let mut invoke = |code, args: &[u8]| -> Result<Vec<u8>> {
                let mut out = Output::default();
                ops.operation(code, &mut Input(args), &mut out, Budget::UNLIMITED)?;
                Ok(out.0)
            };
            invoke(32, &[])?;
            std::fs::rename(root.join("a/kid"), root.join("b/kid"))?;
            invoke(52, &1u32.to_be_bytes())?;
            assert_eq!(invoke(10, &[]), Err(NO_FH));
            invoke(31, &[])?;
            invoke(16, &[])?;
            assert_eq!(Input(&invoke(10, &[])?).opaque(128)?, b.id);
            invoke(16, &[])?;
            assert_eq!(Input(&invoke(10, &[])?).opaque(128)?, volume.root.id);
            invoke(16, &[])?;
            assert_eq!(Input(&invoke(10, &[])?).opaque(128)?, volume.pseudo);
            assert_eq!(invoke(16, &[]), Err(NOENT));
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(root)?;
        result
    }

    #[test]
    fn unlinked_handle_expires_after_last_link() -> std::result::Result<(), String> {
        let path = std::env::temp_dir().join(format!(
            "glidenfs-node-{:x}",
            u64::from_be_bytes(random().map_err(|e| e.to_string())?)
        ));
        std::fs::create_dir(&path).map_err(|e| e.to_string())?;
        let run = || -> Result<()> {
            let volume = Volume::new(&path)?;
            let mut ops = volume.compound(ClientId(1));
            ops.set(Handle::Real(volume.root.clone()));
            let before = lock(&volume.handles)?.objects.len();
            std::fs::write(path.join("one"), b"hello")?;
            std::fs::hard_link(path.join("one"), path.join("two"))?;
            let node = volume.open_child(&volume.root, b"one")?;
            let unlink = |ops: &mut Files<'_>, name: &[u8]| -> Result<()> {
                let mut args = Output::default();
                args.opaque(name)?;
                ops.operation(
                    28,
                    &mut Input(&args.0),
                    &mut Output::default(),
                    Budget::UNLIMITED,
                )
            };
            std::fs::write(path.join("new"), b"other")?;
            ops.operation(
                32,
                &mut Input(&[]),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            for src in [b"two".as_slice(), b"new"] {
                // First rename is an alias. The second replaces one link.
                let mut rename = Output::default();
                rename.opaque(src)?;
                rename.opaque(b"one")?;
                ops.operation(
                    29,
                    &mut Input(&rename.0),
                    &mut Output::default(),
                    Budget::UNLIMITED,
                )?;
                assert!(!node.detached());
                assert!(Arc::ptr_eq(&volume.lookup(&node.id)?, &node));
            }
            unlink(&mut ops, b"one")?;
            assert!(volume.lookup(&node.id).is_ok());
            unlink(&mut ops, b"two")?;
            assert!(matches!(volume.lookup(&node.id), Err(STALE)));
            assert_eq!(lock(&volume.handles)?.objects.len(), before);
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(path).map_err(|e| e.to_string())?;
        result.map_err(|s| format!("{s:?}"))
    }

    // Adversarial confinement tests (namespace lane). The export is a
    // subdirectory of a scratch tree; "outside" is a sibling the host owns.
    struct Escape {
        base: std::path::PathBuf,
        export: std::path::PathBuf,
        outside: std::path::PathBuf,
    }
    impl Escape {
        fn new() -> Result<Self> {
            let base = std::env::temp_dir().join(format!(
                "glidenfs-escape-{:x}",
                u64::from_be_bytes(random()?)
            ));
            let export = base.join("export");
            let outside = base.join("outside");
            std::fs::create_dir_all(&export)?;
            std::fs::create_dir_all(&outside)?;
            std::fs::write(outside.join("secret"), b"secret")?;
            Ok(Self {
                base,
                export,
                outside,
            })
        }
    }
    impl Drop for Escape {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }
    fn op(ops: &mut Files<'_>, code: u32, args: &[u8]) -> Result<Vec<u8>> {
        let mut out = Output::default();
        ops.operation(code, &mut Input(args), &mut out, Budget::UNLIMITED)?;
        Ok(out.0)
    }
    fn name(n: &[u8]) -> Result<Vec<u8>> {
        let mut w = Output::default();
        w.opaque(n)?;
        Ok(w.0)
    }
    #[test]
    fn lookupp_after_directory_leaves_the_export_never_reaches_outside() -> Result<()> {
        let e = Escape::new()?;
        std::fs::create_dir_all(e.export.join("a/kid"))?;
        let volume = Volume::new(&e.export)?;
        let a = volume.open_child(&volume.root, b"a")?;
        let kid = volume.open_child(&a, b"kid")?;
        let mut ops = volume.compound(ClientId(1));
        // Host side: move the pinned directory out of the export.
        std::fs::rename(e.export.join("a/kid"), e.outside.join("kid"))?;
        for _ in 0..2 {
            ops.set(Handle::Real(kid.clone()));
            // LOOKUPP must refuse: its parent is now outside the export.
            let got = op(&mut ops, 16, &[]);
            assert!(got.is_err(), "LOOKUPP escaped the export: {got:?}");
            let got = op(&mut ops, 52, &1u32.to_be_bytes());
            assert!(got.is_err(), "SECINFO_NO_NAME parent escaped: {got:?}");
        }
        // Moving the whole directory under a pinned export directory is
        // legitimate and must follow the new parent.
        std::fs::rename(e.outside.join("kid"), e.export.join("kid"))?;
        ops.set(Handle::Real(kid.clone()));
        op(&mut ops, 16, &[])?;
        assert!(matches!(&ops.current, Some(Handle::Real(n)) if Arc::ptr_eq(n, &volume.root)));
        Ok(())
    }

    // Invariant: no filehandle reaches an object outside its export (RFC 8881
    // 4.2.2: an object no longer in the export is NFS4ERR_STALE).
    #[test]
    fn a_held_handle_whose_directory_left_the_export_is_stale() -> Result<()> {
        let e = Escape::new()?;
        std::fs::create_dir_all(e.export.join("a/kid"))?;
        std::fs::write(e.export.join("a/kid/child"), b"in")?;
        std::fs::write(e.export.join("a/file"), b"in")?;
        let volume = Volume::new(&e.export)?;
        let a = volume.open_child(&volume.root, b"a")?;
        let kid = volume.open_child(&a, b"kid")?;
        let file = volume.open_child(&a, b"file")?;
        let mut ops = volume.compound(ClientId(1));
        let putfh = |ops: &mut Files<'_>, id: &[u8]| op(ops, 22, &name(id)?);
        // Both handles resolve while inside the export.
        putfh(&mut ops, &kid.id)?;
        op(&mut ops, 15, &name(b"child")?)?;
        putfh(&mut ops, &file.id)?;
        // Host side: the directory and the file leave the export.
        std::fs::rename(e.export.join("a/kid"), e.outside.join("kid"))?;
        std::fs::rename(e.export.join("a/file"), e.outside.join("file"))?;
        for h in [&kid, &file] {
            assert_eq!(putfh(&mut ops, &h.id).err(), Some(STALE));
        }
        // A directory moved within the export keeps working.
        std::fs::rename(e.outside.join("kid"), e.export.join("kid"))?;
        putfh(&mut ops, &kid.id)?;
        op(&mut ops, 15, &name(b"child")?)?;
        std::fs::create_dir(e.export.join("d1"))?;
        let d = volume.open_child(&volume.root, b"d1")?;
        std::fs::rename(e.export.join("d1"), e.export.join("a/d2"))?;
        putfh(&mut ops, &d.id)?;
        Ok(())
    }

    // Cost of the containment check on the PUTFH path. Run with
    // `cargo test --release -- --ignored --nocapture containment_cost`.
    #[test]
    #[ignore]
    fn containment_cost() -> Result<()> {
        let e = Escape::new()?;
        std::fs::create_dir_all(e.export.join("a/b/c/d"))?;
        let volume = Volume::new(&e.export)?;
        let mut node = volume.root.clone();
        for n in [&b"a"[..], b"b", b"c", b"d"] {
            node = volume.open_child(&node, n)?;
        }
        let time = |f: &dyn Fn() -> Result<()>| -> Result<(u128, u128)> {
            let mut per = Vec::new();
            for _ in 0..30 {
                let t = std::time::Instant::now();
                for _ in 0..20_000 {
                    f()?;
                }
                per.push(t.elapsed().as_nanos() / 20_000);
            }
            per.sort_unstable();
            Ok((
                per.get(15).copied().unwrap_or(0),
                per.get(28).copied().unwrap_or(0),
            ))
        };
        let before = time(&|| volume.pinned(&node.id).map(|_| ()))?;
        let after = time(&|| volume.lookup(&node.id).map(|_| ()))?;
        let parent = volume.lookup(&node.id)?;
        let lookup = time(&|| Volume::child_descriptor(&parent, b".").map(|_| ()))?;
        println!(
            "PUTFH ns/op (p50,p95) before={before:?} after={after:?}; reference openat2 {lookup:?}"
        );
        Ok(())
    }

    #[test]
    fn lookupp_of_a_directory_moved_to_the_exports_parent_is_refused() -> Result<()> {
        let e = Escape::new()?;
        std::fs::create_dir(e.export.join("d"))?;
        let volume = Volume::new(&e.export)?;
        let d = volume.open_child(&volume.root, b"d")?;
        let mut ops = volume.compound(ClientId(1));
        // Parent of the moved directory is the export root's own parent.
        std::fs::rename(e.export.join("d"), e.base.join("d"))?;
        ops.set(Handle::Real(d));
        assert!(op(&mut ops, 16, &[]).is_err());
        Ok(())
    }

    #[test]
    fn symlink_handles_never_traverse_or_mutate_their_target() -> Result<()> {
        let e = Escape::new()?;
        std::os::unix::fs::symlink(&e.outside, e.export.join("out"))?;
        std::os::unix::fs::symlink("..", e.export.join("up"))?;
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        for link in [b"out".as_slice(), b"up"] {
            ops.set(Handle::Real(volume.root.clone()));
            op(&mut ops, 15, &name(link)?)?;
            let sym = ops.current.clone();
            assert!(matches!(&sym, Some(Handle::Real(n)) if n.kind == fs::FileType::Symlink));
            // Every namespace operation through the symlink handle fails.
            for target in [&b"secret"[..], b"..", b"x"] {
                ops.current = sym.clone();
                let Ok(args) = name(target) else { continue };
                assert!(op(&mut ops, 15, &args).is_err());
                ops.current = sym.clone();
                assert!(op(&mut ops, 28, &args).is_err());
            }
            ops.current = sym.clone();
            assert!(op(&mut ops, 16, &[]).is_err());
            // READLINK reveals text only; it does not follow.
            ops.current = sym.clone();
            op(&mut ops, 27, &[])?;
        }
        assert_eq!(std::fs::read(e.outside.join("secret"))?, b"secret");
        assert_eq!(std::fs::read_dir(&e.outside)?.count(), 1);
        // LOOKUP of the name "secret" through a path-shaped name is not a component.
        ops.set(Handle::Real(volume.root.clone()));
        assert_eq!(
            op(&mut ops, 15, &name(b"out/secret")?).err(),
            Some(Status(10041))
        );
        Ok(())
    }

    #[test]
    fn symlink_swapped_between_lookup_and_next_operation_does_not_escape() -> Result<()> {
        let e = Escape::new()?;
        std::fs::create_dir(e.export.join("d"))?;
        std::fs::write(e.export.join("d/inner"), b"in")?;
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, 15, &name(b"d")?)?;
        let d = ops.current.clone();
        // Host swaps the directory for a symlink to the outside tree.
        std::fs::rename(e.export.join("d"), e.base.join("d-moved"))?;
        std::os::unix::fs::symlink(&e.outside, e.export.join("d"))?;
        // The held handle still names the original directory object.
        ops.current = d.clone();
        assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
        ops.current = d;
        op(&mut ops, 15, &name(b"inner")?)?;
        // A fresh LOOKUP of the swapped name yields the symlink, not its target.
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, 15, &name(b"d")?)?;
        assert!(matches!(&ops.current, Some(Handle::Real(n)) if n.kind == fs::FileType::Symlink));
        assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
        // Swap during the opposite order: LOOKUP symlink-to-be after planting.
        std::fs::remove_file(e.export.join("d"))?;
        std::os::unix::fs::symlink(&e.outside, e.export.join("late"))?;
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, 15, &name(b"late")?)?;
        assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
        Ok(())
    }

    #[test]
    fn open_through_a_planted_symlink_is_refused() -> Result<()> {
        let e = Escape::new()?;
        std::os::unix::fs::symlink(e.outside.join("secret"), e.export.join("s"))?;
        let volume = Volume::new(&e.export)?;
        let node = volume.open_child(&volume.root, b"s")?;
        assert_eq!(reopen(&node, 1).err(), Some(Status(10029)));
        Ok(())
    }

    #[test]
    fn lookup_and_link_on_a_non_directory_current_handle() -> Result<()> {
        let e = Escape::new()?;
        std::os::unix::fs::symlink(&e.outside, e.export.join("l"))?;
        std::fs::write(e.export.join("f"), b"x")?;
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        for (object, status) in [(&b"l"[..], 10029), (b"f", 20)] {
            ops.set(Handle::Real(volume.open_child(&volume.root, object)?));
            assert_eq!(op(&mut ops, 15, &name(b"x")?).err(), Some(Status(status)));
        }
        // LINK: source regular file saved, destination directory is a symlink.
        ops.set(Handle::Real(volume.open_child(&volume.root, b"f")?));
        op(&mut ops, 32, &[])?;
        ops.set(Handle::Real(volume.open_child(&volume.root, b"l")?));
        assert_eq!(op(&mut ops, 11, &name(b"x")?).err(), Some(Status(10029)));
        assert!(!e.outside.join("x").exists());
        Ok(())
    }

    // RFC 8881 §4.2.2: persistent handles survive a restart; §4.2.3 volatile
    // ones may expire at any time. Only a recovery export keeps its ids
    // across restarts, so only it may advertise FH4_PERSISTENT.
    #[test]
    fn fh_expire_type_describes_the_handles_the_export_really_gives() -> Result<()> {
        let e = Escape::new()?;
        let expire = |volume: &Volume| -> Result<u32> {
            let mut ops = volume.compound(ClientId(1));
            ops.set(Handle::Real(volume.root.clone()));
            let mut args = Output::default();
            attrs::bitmap(&mut args, 1 << 2)?;
            let out = op(&mut ops, 9, &args.0)?;
            Input(out.get(out.len() - 4..).ok_or(BAD_XDR)?).word()
        };
        let volume = Volume::new(&e.export)?;
        assert!(volume.recovery.is_none());
        assert_eq!(expire(&volume)?, attrs::fh_expire_type(false));
        assert_eq!(attrs::fh_expire_type(false), 2); // FH4_VOLATILE_ANY
        assert_eq!(attrs::fh_expire_type(true), 0); // FH4_PERSISTENT
        Ok(())
    }

    // RFC 8881 §14.4 and §5.8.2.11. Names are bytes. The departure from
    // "UTF-8 only" is declared with FSCHARSET_CAP4_CONTAINS_NON_UTF8.
    #[test]
    fn non_utf8_names_round_trip_and_fs_charset_cap_declares_them() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let e = Escape::new()?;
        let raw: &[u8] = b"\xff\xfe-latin1-\xe9";
        std::fs::write(e.export.join(std::ffi::OsStr::from_bytes(raw)), b"x")?;
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let mut args = Output::default();
        attrs::bitmap(&mut args, 1 << 76)?;
        let out = op(&mut ops, 9, &args.0)?;
        assert_eq!(Input(out.get(out.len() - 4..).ok_or(BAD_XDR)?).word()?, 1);
        // LOOKUP by the same bytes finds the file, and READDIR returns them unchanged.
        op(&mut ops, 15, &name(raw)?)?;
        ops.set(Handle::Real(volume.root.clone()));
        let mut list = Output::default();
        list.quad(0);
        list.quad(0);
        list.words(&[4096, 4096]);
        attrs::bitmap(&mut list, 0)?;
        let out = op(&mut ops, 26, &list.0)?;
        assert!(out.windows(raw.len()).any(|w| w == raw));
        Ok(())
    }

    type Page = (u64, Vec<(u64, Vec<u8>)>, bool);
    // One READDIR page: (verifier, [(cookie, name)], eof).
    fn page(ops: &mut Files<'_>, cookie: u64, verifier: u64) -> Result<Page> {
        let mut args = Output::default();
        args.quad(cookie);
        args.quad(verifier);
        args.words(&[4096, 160]);
        attrs::bitmap(&mut args, 0)?;
        let out = op(ops, 26, &args.0)?;
        let mut x = Input(&out);
        let verifier = x.quad()?;
        let mut entries = Vec::new();
        while x.word()? == 1 {
            let cookie = x.quad()?;
            let name = x.opaque(255)?.to_vec();
            x.take(8)?; // empty attribute bitmap and value
            entries.push((cookie, name));
        }
        Ok((verifier, entries, x.word()? == 1))
    }

    // RFC 8881 §18.23.3: the cookie SHOULD NOT change when the directory is
    // modified. Continuing with the last issued cookie after an unrelated
    // mutation (here: removing an entry already returned) must return every
    // remaining entry exactly once, not NFS4ERR_NOT_SAME.
    #[test]
    fn readdir_continuation_survives_an_unrelated_mutation() -> Result<()> {
        let e = Escape::new()?;
        let names: Vec<Vec<u8>> = (0..40)
            .map(|i| format!("entry-{i:03}").into_bytes())
            .collect();
        for n in &names {
            std::fs::write(
                e.export.join(std::str::from_utf8(n).map_err(|_| BAD_XDR)?),
                b"",
            )?;
        }
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let (mut cookie, mut verifier) = (0, 0);
        let mut seen = Vec::new();
        for pages in 0.. {
            assert!(pages < 100, "listing does not terminate");
            ops.set(Handle::Real(volume.root.clone()));
            let (next, entries, eof) = page(&mut ops, cookie, verifier)?;
            verifier = next;
            seen.extend(entries.iter().map(|(_, n)| n.clone()));
            if eof {
                break;
            }
            cookie = entries.last().ok_or(BAD_XDR)?.0;
            // Unrelated to the continuation: an entry the client already holds.
            let first = &entries.first().ok_or(BAD_XDR)?.1;
            op(&mut ops, 28, &name(first)?)?;
        }
        seen.sort();
        assert_eq!(seen, names);
        Ok(())
    }

    #[test]
    fn readdir_continuation_after_its_anchor_vanishes_is_not_same() -> Result<()> {
        let e = Escape::new()?;
        for i in 0..40 {
            std::fs::write(e.export.join(format!("entry-{i:03}")), b"")?;
        }
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let (verifier, entries, eof) = page(&mut ops, 0, 0)?;
        assert!(!eof);
        let (cookie, last) = entries.last().ok_or(BAD_XDR)?.clone();
        op(&mut ops, 28, &name(&last)?)?;
        assert_eq!(page(&mut ops, cookie, verifier).err(), Some(Status(10027)));
        // A cookie the server never issued stays NOT_SAME once the verifier is stale.
        assert_eq!(
            page(&mut ops, cookie + 1, verifier).err(),
            Some(Status(10027))
        );
        Ok(())
    }

    #[test]
    fn readlink_of_a_non_symlink_is_wrong_type() -> Result<()> {
        let e = Escape::new()?;
        std::fs::write(e.export.join("f"), b"x")?;
        std::fs::create_dir(e.export.join("d"))?;
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Pseudo);
        assert_eq!(op(&mut ops, 27, &[]).err(), Some(WRONG_TYPE));
        for object in [b"f", b"d"] {
            ops.set(Handle::Real(volume.open_child(&volume.root, object)?));
            assert_eq!(op(&mut ops, 27, &[]).err(), Some(WRONG_TYPE));
        }
        Ok(())
    }

    // RFC 8881 §18.9: only a directory cannot be the source of a LINK.
    #[test]
    fn link_of_a_fifo_makes_a_second_name_for_the_same_object() -> Result<()> {
        let e = Escape::new()?;
        fs::mknodat(
            fs::CWD,
            e.export.join("p"),
            fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )?;
        let volume = Volume::new(&e.export)?;
        let mut ops = volume.compound(ClientId(1));
        let fifo = volume.open_child(&volume.root, b"p")?;
        ops.set(Handle::Real(fifo.clone()));
        op(&mut ops, 32, &[])?;
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, 11, &name(b"p2")?)?;
        let (a, b) = (
            std::fs::metadata(e.export.join("p"))?,
            std::fs::metadata(e.export.join("p2"))?,
        );
        assert_eq!((a.ino(), a.nlink()), (b.ino(), 2));
        Ok(())
    }
}
