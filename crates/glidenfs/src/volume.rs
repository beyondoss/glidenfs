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
mod open;
mod recovery;
mod state;
#[cfg(test)]
mod state_gaps;
#[cfg(test)]
mod stateid_matrix;
mod storage;
#[cfg(test)]
mod tests;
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
    /// The RPCSEC_GSS services an export accepts; `None` for AUTH_SYS.
    pub(crate) services: Option<glidenfs_kernels::service::Services>,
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
                if let Some(services) = self.services {
                    // RFC 8881 §18.29, Kerberos V5, default QOP: one entry
                    // for each service the export accepts (§2.6.3.1.1.5).
                    use glidenfs_kernels::service::{INTEGRITY, NONE, PRIVACY};
                    let accepted: Vec<u32> = [NONE, INTEGRITY, PRIVACY]
                        .into_iter()
                        .filter(|service| services.accepts(*service))
                        .collect();
                    budget.check(x, 4 + 28 * accepted.len())?;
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
}
