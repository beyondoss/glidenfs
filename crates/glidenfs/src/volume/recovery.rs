//! Restore handles by descending from the export's pinned root. A kernel
//! file handle is an identity input only. Never open a client-provided ID
//! with open_by_handle_at or interpret it as a pathname.
use super::*;
use name_to_handle_at::{AT_EMPTY_PATH, name_to_handle_at};
use std::{io::Read, sync::atomic::AtomicUsize, time::UNIX_EPOCH};

type Id = [u8; CHILD_ID_BYTES];

// Bound the startup index separately from the live descriptor table.
// Count distinct objects. An arbitrary number of links share one entry.
const PROCESS_OBJECTS: usize = 1 << 20;
const EXPORT_OBJECTS: usize = 1 << 17;

struct Entry {
    parent: Id,
    name: Box<[u8]>,
    inode: u64,
}

pub(super) struct Index {
    key: [u8; 32],
    pub(super) root: Id,
    pub(super) pseudo: Id,
    entries: HashMap<Id, Entry>,
    remaining: AtomicUsize,
}

fn read_key(path: &Path) -> io::Result<[u8; 32]> {
    let path = path.with_file_name(".glidenfs-key");
    let mut file = File::from(fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.len() != 32
        || m.mode() & 0o7777 != 0o600
        || m.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(io::Error::other(
            "expected a private 32-byte export key, mode 0600",
        ));
    }
    let mut key = [0; 32];
    file.read_exact(&mut key)?;
    Ok(key)
}

fn derive<const N: usize>(key: &[u8; 32], domain: &[u8]) -> [u8; N] {
    let mut bytes = [0; N];
    blake3::Hasher::new_keyed(key)
        .update(domain)
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

fn object_id(key: &[u8; 32], file: &File, m: &Metadata) -> io::Result<Id> {
    let (native, _) = name_to_handle_at(file, Path::new(""), AT_EMPTY_PATH)?;
    let created = m
        .created()?
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let mut id = [0; CHILD_ID_BYTES];
    blake3::Hasher::new_keyed(key)
        .update(b"glidenfs/object/v1")
        .update(&created.as_nanos().to_be_bytes())
        .update(&native.handle_type.to_be_bytes())
        .update(&native.handle)
        .finalize_xof()
        .fill(&mut id);
    Ok(id)
}

impl Index {
    pub(super) fn load(
        path: &Path,
        file: &File,
        metadata: &Metadata,
        exports: usize,
    ) -> io::Result<Self> {
        // Cooperative exclusion on this host only. The launcher must fence
        // other writers before attaching persistent storage on another host.
        fs::flock(file, fs::FlockOperation::NonBlockingLockExclusive)?;
        if fs::fstatfs(file)?.f_type != 0xef53 {
            return Err(io::Error::other("recovery requires an ext4 export"));
        }
        let key = read_key(path)?;
        let root = object_id(&key, file, metadata)?;
        let pseudo = derive(&key, b"glidenfs/pseudo/v1");
        if root == pseudo {
            return Err(io::Error::other("reserved file handle collision"));
        }
        let limit = PROCESS_OBJECTS
            .checked_div(exports)
            .ok_or(io::ErrorKind::InvalidInput)?
            .min(EXPORT_OBJECTS);
        let mut entries = HashMap::<Id, Entry>::new();
        let mut stack = vec![(root, fs::Dir::read_from(file)?)];
        while let Some((parent, dir)) = stack.last_mut() {
            let Some(next) = dir.next() else {
                stack.pop();
                continue;
            };
            let next = next?;
            let name = next.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let child = File::from(fs::openat2(
                dir.fd()?,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            )?);
            let m = child.metadata()?;
            let id = object_id(&key, &child, &m)?;
            if let Some(entry) = entries.get(&id) {
                if entry.inode == m.ino() && !m.is_dir() {
                    continue;
                }
                return Err(io::Error::other("duplicate object identity"));
            }
            if id == root || id == pseudo {
                return Err(io::Error::other("reserved file handle collision"));
            }
            if entries.len() >= limit {
                return Err(io::Error::other("recovery index exhausted"));
            }
            entries.insert(
                id,
                Entry {
                    parent: *parent,
                    name: name.into(),
                    inode: m.ino(),
                },
            );
            if m.is_dir() {
                let directory = fs::openat2(
                    &child,
                    c".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    RESOLVE,
                )?;
                stack.push((id, fs::Dir::new(directory)?));
            }
        }
        Ok(Self {
            key,
            root,
            pseudo,
            remaining: AtomicUsize::new(limit - entries.len()),
            entries,
        })
    }

    pub(super) fn id(&self, file: &File, m: &Metadata) -> io::Result<Id> {
        object_id(&self.key, file, m)
    }

    // Parent IDs survive a rename. Mutations pin their source and victim
    // before changing the namespace. Restart descent at the deepest pinned
    // ancestor and recheck after acquiring each directory's mutation lock.
    pub(super) fn resolve(&self, volume: &Volume, id: &[u8]) -> Result<Arc<Node>> {
        let mut current: Id = id.try_into().map_err(|_| STALE)?;
        let mut route = Vec::new();
        let mut node = loop {
            if let Some(known) = volume.pinned(&current)? {
                break known;
            }
            let entry = self.entries.get(&current).ok_or(STALE)?;
            route.push((current, &entry.name));
            current = entry.parent;
        };
        for (expected, name) in route.into_iter().rev() {
            let parent = node;
            let _guard = lock(&parent.namespace)?;
            node = if let Some(known) = volume.pinned(&expected)? {
                known
            } else {
                let child = Volume::child_descriptor(&parent, name)
                    .map_err(|e| if e == NOENT { STALE } else { e })?;
                volume.pin_checked(child, Some(&expected))?
            };
        }
        Ok(node)
    }
}

impl Node {
    pub(super) fn check_id(self: &Arc<Self>, expected: Option<&[u8]>) -> Result<Arc<Self>> {
        if expected.is_some_and(|id| id != self.id) {
            return Err(STALE);
        }
        Ok(self.clone())
    }
}

impl Volume {
    pub(crate) fn recover(
        path: &Path,
        exports: usize,
        service: Option<&str>,
        peer: &str,
    ) -> io::Result<(Self, [u8; 18])> {
        let mut volume = Self::build(path, Some(exports))?;
        let index = volume
            .recovery
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let owner = derive(&index.key, b"glidenfs/owner/v1");
        let mut binding = blake3::Hasher::new_keyed(&index.key);
        binding.update(b"glidenfs/reclaims/v1").update(&index.root);
        if let Some(name) = service {
            binding
                .update(b"krb5i\0")
                .update(name.as_bytes())
                .update(b"\0")
                .update(peer.as_bytes());
        } else {
            binding.update(b"trusted fixture");
        }
        volume.grace = Some(grace::Grace::load(
            path.parent().ok_or(io::ErrorKind::InvalidInput)?,
            binding.finalize().into(),
        )?);
        Ok((volume, owner))
    }

    // Reserve before namespace publication, refund on syscall failure.
    // A failure in the following durability barrier cannot undo publication.
    pub(super) fn publish(&self, op: impl FnOnce() -> Result<()>) -> Result<()> {
        let Some(index) = &self.recovery else {
            return op();
        };
        index
            .remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                free.checked_sub(1)
            })
            .map_err(|_| RESOURCE)?;
        let result = op();
        if result.is_err() {
            index.remaining.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    pub(super) fn removed(&self) {
        if let Some(index) = &self.recovery {
            index.remaining.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn check_directory_mode(&self, mode: u32) -> Result<()> {
        if self.recovery.is_some() && mode & 0o500 != 0o500 {
            return Err(Status(13));
        }
        Ok(())
    }
}
