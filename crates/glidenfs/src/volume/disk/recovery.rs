//! Restore handles by descending from the export's pinned root. A kernel
//! file handle is an identity input only. Never open a client-provided ID
//! with open_by_handle_at or interpret it as a pathname.
use super::*;
use glidenfs_kernels::identity::NOBODY;
use name_to_handle_at::{AT_EMPTY_PATH, name_to_handle_at};
use std::{io::Read, time::UNIX_EPOCH};

type Id = [u8; CHILD_ID_BYTES];

pub(in crate::volume) struct Index {
    /// The directory of the server's own files.
    pub(in crate::volume) private: File,
    pub(in crate::volume) key: [u8; 32],
    pub(in crate::volume) root: Id,
    pub(in crate::volume) pseudo: Id,
}

fn read_key(on: &AsPrivate, private: &File) -> io::Result<[u8; 32]> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let opened = on.run(|| fs::openat(private, ".glidenfs-key", flags, Mode::empty()))?;
    let mut file = File::from(opened);
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.len() != 32
        || m.mode() & 0o7777 != 0o600
        || m.uid() != super::identity::private_uid()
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

pub(crate) fn object_id(key: &[u8; 32], file: &File, m: &Metadata) -> io::Result<Id> {
    object_id_at(key, file, Path::new(""), AT_EMPTY_PATH, m.created()?)
}

/// The identity of what `name` shows in `dir`, born at `created`.
pub(in crate::volume) fn object_id_at(
    key: &[u8; 32],
    dir: &File,
    name: &Path,
    flags: i32,
    created: std::time::SystemTime,
) -> io::Result<Id> {
    let (native, _) = name_to_handle_at(dir, name, flags)?;
    let created = created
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
    pub(in crate::volume) fn load(
        private: File,
        file: &File,
        metadata: &Metadata,
        exports: usize,
    ) -> io::Result<(Self, catalog::Catalog)> {
        // Typed refusal first: tmpfs, ramfs, or a mount without device flush.
        storage::require_durable(file)?;
        if fs::fstatfs(file)?.f_type != 0xef53 {
            return Err(io::Error::other("recovery requires an ext4 export"));
        }
        let key = read_key(&AsPrivate::private(), &private)?;
        let root = object_id(&key, file, metadata)?;
        let pseudo = derive(&key, b"glidenfs/pseudo/v1");
        if root == pseudo {
            return Err(io::Error::other("reserved file handle collision"));
        }
        let catalog = scan(&key, file, &root, &pseudo, exports)?;
        let index = Self {
            private,
            key,
            root,
            pseudo,
        };
        Ok((index, catalog))
    }
}

// Keep only names and identities on the stack. A deep tree must not need
// one open directory per level, especially when starting many exports.
struct Directory {
    id: Vec<u8>,
    children: Vec<(Id, Vec<u8>)>,
}

/// The state of one export scan: the identities seen so far, and the link
/// counts still owed by hard links not yet found.
struct Scan<'a> {
    key: &'a [u8; 32],
    file: &'a File,
    root: &'a [u8],
    pseudo: &'a [u8],
    catalog: catalog::Catalog,
    missing: HashMap<Id, u64>,
}

/// Remove what a crash left under private names: no client ever saw them. A
/// directory among them is empty, since nothing is made inside one before it
/// is published; anything else fails the attach.
fn remove_private(here: &File, names: &[Vec<u8>]) -> io::Result<()> {
    for name in names {
        let stat = fs::statat(here, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW)?;
        let flags = if fs::FileType::from_raw_mode(stat.st_mode).is_dir() {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        fs::unlinkat(here, name.as_slice(), flags)?;
        crate::report::report(format_args!(
            "removed a private name left by an unfinished create"
        ));
    }
    if names.is_empty() {
        Ok(())
    } else {
        here.sync_all()
    }
}

/// In a confined process every file in the export belongs to ids of its window:
/// no other id can be a caller's, and the dropped groups of a request can then
/// own nothing here. An id the namespace does not map shows as 65534, like a
/// real one, but even the server may not write its file.
fn owned_ids(pin: &File, m: &Metadata) -> io::Result<()> {
    let Some(owned) = super::identity::owned() else {
        return Ok(());
    };
    let inside = |id: u32| id < owned.policy.window;
    let unmapped = (m.uid() == NOBODY || m.gid() == NOBODY)
        && fs::accessat(
            fs::CWD,
            super::proc_path(pin).as_str(),
            fs::Access::WRITE_OK,
            AtFlags::EACCESS,
        )
        .is_err();
    if inside(m.uid()) && inside(m.gid()) && !unmapped {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "inode {} is owned by {}:{}, outside the export's ids",
        m.ino(),
        m.uid(),
        m.gid()
    )))
}

const SCAN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

impl Scan<'_> {
    /// Record every entry of `here`, queueing its subdirectories on `current`.
    fn read_entries(&mut self, here: &File, current: &mut Directory) -> io::Result<()> {
        let mut left = Vec::new();
        for next in fs::Dir::read_from(here)? {
            let next = next?;
            let name = next.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if private(name) {
                left.push(name.to_vec());
                continue;
            }
            let child = File::from(fs::openat2(
                here,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            )?);
            let m = child.metadata()?;
            owned_ids(&child, &m)?;
            let id = object_id(self.key, &child, &m)?;
            if id == self.root || id == self.pseudo {
                return Err(io::Error::other("reserved file handle collision"));
            }
            if m.is_dir() {
                current.children.push((id, name.to_vec()));
            } else if m.nlink() > 1 {
                let count = self.missing.entry(id).or_insert(m.nlink());
                *count = count
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("inconsistent link count"))?;
            }
            self.catalog
                .remember(&id, m.ino(), catalog::Route::new(&current.id, name))
                .map_err(|e| {
                    io::Error::other(format!("duplicate identity or export name limit: {e:?}"))
                })?;
        }
        remove_private(here, &left)
    }

    /// Return only to previously verified ancestors. Reuse the pinned root
    /// directly. Never enumerate an unverified ".." directory.
    fn ascend(&self, here: &File, parent: &Directory, at_root: bool) -> io::Result<File> {
        if at_root {
            return self.file.try_clone();
        }
        let up = File::from(fs::openat2(
            here,
            c"..",
            SCAN_FLAGS,
            Mode::empty(),
            ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )?);
        if object_id(self.key, &up, &up.metadata()?)? != parent.id.as_slice() {
            return Err(io::Error::other("directory moved during export scan"));
        }
        Ok(up)
    }

    /// Open the subdirectory `name` of `here` and check it is still `id`.
    fn descend(&self, here: &File, name: &[u8], id: &Id) -> io::Result<File> {
        let down = File::from(fs::openat2(here, name, SCAN_FLAGS, Mode::empty(), RESOLVE)?);
        if object_id(self.key, &down, &down.metadata()?)? != *id {
            return Err(io::Error::other("directory changed during export scan"));
        }
        Ok(down)
    }

    fn finish(self) -> io::Result<catalog::Catalog> {
        if self.missing.values().any(|n| *n != 0) {
            return Err(io::Error::other("hard link outside export"));
        }
        Ok(self.catalog)
    }
}

fn scan(
    key: &[u8; 32],
    file: &File,
    root: &[u8],
    pseudo: &[u8],
    exports: usize,
) -> io::Result<catalog::Catalog> {
    AsServer::server().run(|| walk(key, file, root, pseudo, exports))
}

fn walk(
    key: &[u8; 32],
    file: &File,
    root: &[u8],
    pseudo: &[u8],
    exports: usize,
) -> io::Result<catalog::Catalog> {
    let mut scan = Scan {
        key,
        file,
        root,
        pseudo,
        catalog: catalog::Catalog::new(exports),
        missing: HashMap::new(),
    };
    let mut parents = Vec::<Directory>::new();
    let mut current = Directory {
        id: root.to_vec(),
        children: Vec::new(),
    };
    let mut here = file.try_clone()?;
    owned_ids(&here, &here.metadata()?)?;
    loop {
        scan.read_entries(&here, &mut current)?;
        #[cfg(test)]
        crate::seam::site(crate::seam::Site::Scanned);
        while current.children.is_empty() {
            let Some(parent) = parents.pop() else {
                return scan.finish();
            };
            here = scan.ascend(&here, &parent, parents.is_empty())?;
            current = parent;
        }
        let (id, name) = current.children.pop().ok_or(io::ErrorKind::InvalidData)?;
        here = scan.descend(&here, &name, &id)?;
        parents.push(current);
        current = Directory {
            id: id.to_vec(),
            children: Vec::new(),
        };
    }
}

/// Scan `file` as an export whose root and pseudo-root identities are the
/// given ones: a test names the identities an entry must not take.
#[cfg(test)]
pub(crate) fn scan_reserving(
    key: &[u8; 32],
    file: &File,
    root: &[u8],
    pseudo: &[u8],
) -> io::Result<()> {
    scan(key, file, root, pseudo, 1).map(|_| ())
}

impl Volume {
    /// A scanned fixture export. It takes no flock: a lock outlives its
    /// closed descriptor while any forked child still holds a copy, so a test
    /// that reopens a root another thread's `Command` forked past would fail
    /// on timing. The exclusion itself is `LockedRoot::open`'s, used by `attach`.
    #[cfg(test)]
    pub(crate) fn ephemeral(path: &Path, exports: usize) -> io::Result<Self> {
        Self::scan_ephemeral(LockedRoot(File::open(path)?), exports, Shares::solo())
    }

    pub(crate) fn attach(
        locked: LockedRoot,
        private: &File,
        exports: usize,
        recovery: bool,
        shares: Shares,
    ) -> io::Result<Self> {
        if recovery {
            return Self::from_root(locked.0, Some(private.try_clone()?), exports, shares);
        }
        // Ephemeral storage (random identity, nothing persisted) is a test
        // fixture. A production build has no way to construct it.
        #[cfg(not(feature = "fixture"))]
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ephemeral storage needs a fixture build; use recovery mode",
        ));
        #[cfg(feature = "fixture")]
        Self::scan_ephemeral(locked, exports, shares)
    }

    #[cfg(any(test, feature = "fixture"))]
    fn scan_ephemeral(locked: LockedRoot, exports: usize, shares: Shares) -> io::Result<Self> {
        let mut volume = Self::from_root(locked.0, None, exports, shares)?;
        let root = &volume.root;
        let catalog = scan(
            &volume.identity_key,
            &root.file,
            &root.id,
            &volume.pseudo,
            exports,
        )?;
        volume.catalog = Mutex::new(catalog);
        Ok(volume)
    }

    /// `scope` names the listener's grant. A changed grant starts a new
    /// recovery epoch, so reclaims never cross grants.
    pub(crate) fn configure_recovery(&mut self, scope: &[u8]) -> io::Result<[u8; 18]> {
        let index = self.recovery.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let owner = derive(&index.key, b"glidenfs/owner/v1");
        let mut binding = blake3::Hasher::new_keyed(&index.key);
        binding.update(b"glidenfs/reclaims/v1").update(&index.root);
        binding.update(scope);
        let private = &index.private;
        let records = records::Records::load(private, binding.finalize().into(), |stamp| {
            epoch::bind(private, &index.key, &index.root, stamp)
        })?;
        self.records = Some(records);
        Ok(owner)
    }
}
