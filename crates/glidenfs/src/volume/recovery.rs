//! Restore handles by descending from the export's pinned root. A kernel
//! file handle is an identity input only. Never open a client-provided ID
//! with open_by_handle_at or interpret it as a pathname.
use super::*;
use name_to_handle_at::{AT_EMPTY_PATH, name_to_handle_at};
use std::{io::Read, time::UNIX_EPOCH};

type Id = [u8; CHILD_ID_BYTES];

pub(super) struct Index {
    pub(super) key: [u8; 32],
    pub(super) root: Id,
    pub(super) pseudo: Id,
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

pub(super) fn object_id(key: &[u8; 32], file: &File, m: &Metadata) -> io::Result<Id> {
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
    ) -> io::Result<(Self, cache::Catalog)> {
        // Typed refusal first: tmpfs, ramfs, or a mount without device flush.
        storage::require_durable(file)?;
        if fs::fstatfs(file)?.f_type != 0xef53 {
            return Err(io::Error::other("recovery requires an ext4 export"));
        }
        let key = read_key(path)?;
        let root = object_id(&key, file, metadata)?;
        let pseudo = derive(&key, b"glidenfs/pseudo/v1");
        if root == pseudo {
            return Err(io::Error::other("reserved file handle collision"));
        }
        let catalog = scan(&key, file, &root, &pseudo, exports)?;
        Ok((Self { key, root, pseudo }, catalog))
    }
}

// Keep only names and identities on the stack. A deep tree must not need
// one open directory per level, especially when starting many exports.
struct Directory {
    id: Vec<u8>,
    children: Vec<(Id, Vec<u8>)>,
}

fn scan(
    key: &[u8; 32],
    file: &File,
    root: &[u8],
    pseudo: &[u8],
    exports: usize,
) -> io::Result<cache::Catalog> {
    let mut catalog = cache::Catalog::new(exports);
    let mut missing = HashMap::<Id, u64>::new();
    let mut parents = Vec::<Directory>::new();
    let mut current = Directory {
        id: root.to_vec(),
        children: Vec::new(),
    };
    let mut here = file.try_clone()?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    loop {
        for next in fs::Dir::read_from(&here)? {
            let next = next?;
            let name = next.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let child = File::from(fs::openat2(
                &here,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            )?);
            let m = child.metadata()?;
            let id = object_id(key, &child, &m)?;
            if id == root || id == pseudo {
                return Err(io::Error::other("reserved file handle collision"));
            }
            if m.is_dir() {
                current.children.push((id, name.to_vec()));
            } else if m.nlink() > 1 {
                let count = missing.entry(id).or_insert(m.nlink());
                *count = count
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("inconsistent link count"))?;
            }
            catalog
                .remember(&id, m.ino(), cache::Route::new(&current.id, name))
                .map_err(|_| io::Error::other("duplicate identity or export name limit"))?;
        }
        while current.children.is_empty() {
            let Some(parent) = parents.pop() else {
                if missing.values().any(|n| *n != 0) {
                    return Err(io::Error::other("hard link outside export"));
                }
                return Ok(catalog);
            };
            // Return only to previously verified ancestors. Reuse the pinned
            // root directly. Never enumerate an unverified ".." directory.
            here = if parents.is_empty() {
                file.try_clone()?
            } else {
                let up = File::from(fs::openat2(
                    &here,
                    c"..",
                    flags,
                    Mode::empty(),
                    ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
                )?);
                if object_id(key, &up, &up.metadata()?)? != parent.id.as_slice() {
                    return Err(io::Error::other("directory moved during export scan"));
                }
                up
            };
            current = parent;
        }
        let (id, name) = current.children.pop().ok_or(io::ErrorKind::InvalidData)?;
        here = File::from(fs::openat2(
            &here,
            name.as_slice(),
            flags,
            Mode::empty(),
            RESOLVE,
        )?);
        if object_id(key, &here, &here.metadata()?)? != id {
            return Err(io::Error::other("directory changed during export scan"));
        }
        parents.push(current);
        current = Directory {
            id: id.to_vec(),
            children: Vec::new(),
        };
    }
}

impl Volume {
    #[cfg(test)]
    pub(crate) fn ephemeral(path: &Path, exports: usize) -> io::Result<Self> {
        Self::scan_ephemeral(LockedRoot::open(path)?, path, exports)
    }

    pub(crate) fn attach(
        locked: LockedRoot,
        path: &Path,
        exports: usize,
        recovery: bool,
    ) -> io::Result<Self> {
        if recovery {
            return Self::from_root(locked.0, path, exports, true);
        }
        // Ephemeral storage (random identity, nothing persisted) is a test
        // fixture. A production build has no way to construct it.
        #[cfg(not(feature = "fixture"))]
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ephemeral storage needs a fixture build; use recovery mode",
        ));
        #[cfg(feature = "fixture")]
        Self::scan_ephemeral(locked, path, exports)
    }

    #[cfg(any(test, feature = "fixture"))]
    fn scan_ephemeral(locked: LockedRoot, path: &Path, exports: usize) -> io::Result<Self> {
        let mut volume = Self::from_root(locked.0, path, exports, false)?;
        let root = &volume.root;
        let catalog = scan(
            &volume.identity_key,
            &root.file,
            &root.id,
            &volume.pseudo,
            exports,
        )?;
        volume
            .handles
            .get_mut()
            .map_err(|_| io::Error::other("handle table poisoned"))?
            .catalog = catalog;
        Ok(volume)
    }

    pub(crate) fn configure_recovery(
        &mut self,
        path: &Path,
        service: Option<&str>,
        peer: &str,
    ) -> io::Result<[u8; 18]> {
        let index = self.recovery.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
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
        let root = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut grace = grace::Grace::load(root, binding.finalize().into())?;
        grace.bind(|stamp| epoch::bind(root, &index.key, &index.root, stamp))?;
        self.grace = Some(grace);
        Ok(owner)
    }
}
