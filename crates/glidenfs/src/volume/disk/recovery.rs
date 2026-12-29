//! What an export with recovery keeps in its private directory: the key its
//! handles are checked with, and from it the identity of its records.
use super::staging::Staging;
use super::*;
use crate::volume::{object, resume, snapshot};
use std::io::Read;

pub(in crate::volume) struct Index {
    /// The directory of the server's own files.
    pub(in crate::volume) private: File,
    pub(in crate::volume) key: [u8; 32],
    pub(in crate::volume) root: ObjectId,
    pub(in crate::volume) staging: Staging,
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

impl Index {
    pub(in crate::volume) fn load(private: File, file: &File) -> io::Result<Self> {
        // Typed refusal first: tmpfs, ramfs, or a mount without device flush.
        storage::require_durable(file)?;
        if fs::fstatfs(file)?.f_type != 0xef53 {
            return Err(io::Error::other("recovery requires an ext4 export"));
        }
        let key = read_key(&AsPrivate::private(), &private)?;
        let root = object::of(&key, file)?;
        let staging = Staging::new(&private)?;
        Ok(Self {
            private,
            key,
            root,
            staging,
        })
    }
}

impl Volume {
    pub(crate) fn attach(
        locked: LockedRoot,
        private: &File,
        exports: usize,
        recovery: bool,
        shares: Shares,
    ) -> io::Result<Self> {
        // The same open file description, so the lock covers what is served.
        let tree = locked.0.try_clone()?;
        let held = |volume: io::Result<Self>| {
            volume.map(|mut volume| {
                volume.tree_lock = Some(locked);
                volume
            })
        };
        if recovery {
            // While the volume has room: clients may leave none.
            snapshot::provision(private)?;
            resume::provision(private)?;
            let private = Some(private.try_clone()?);
            return held(Self::from_root(tree, private, exports, shares, None));
        }
        // Ephemeral storage (random identity, nothing persisted) is a test
        // fixture. A production build has no way to construct it.
        #[cfg(not(feature = "fixture"))]
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ephemeral storage needs a fixture build; use recovery mode",
        ));
        #[cfg(feature = "fixture")]
        held(Self::from_root(tree, None, exports, shares, None))
    }

    /// Read the export's client records. `security` names the RPC flavors it
    /// takes, which with its identity settings are the terms they were written
    /// under. The grant is not part of them: whom it admits is asked of each
    /// record (`Records::recovery`), so reclaims never cross grants.
    pub(crate) fn configure_recovery(&mut self, security: &[u8]) -> io::Result<[u8; 18]> {
        // Before anyone is served: a resent create finds nothing of its own.
        self.clear_staged();
        self.load_records(security, None)
    }

    /// [`Self::configure_recovery`] without what a start does: with `epoch`,
    /// the records are this instance's own, and the epoch file is not asked.
    pub(in crate::volume) fn load_records(
        &mut self,
        security: &[u8],
        epoch: Option<u64>,
    ) -> io::Result<[u8; 18]> {
        let terms = resume::digest(&self.identity, security);
        let index = self.recovery.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let owner = derive(&index.key, b"glidenfs/owner/v1");
        let mut tag = blake3::Hasher::new_keyed(&index.key);
        tag.update(b"glidenfs/reclaims/v2").update(&index.root);
        let private = &index.private;
        let keys = records::Keys {
            tag: tag.finalize().into(),
            // A client's name does not change with the grant: what a clean
            // stop saved is found under it after peers were added or removed.
            names: derive(&index.key, b"glidenfs/client-names/v1"),
            terms,
        };
        let mut counted = 0;
        let records = records::Records::load(private, keys, |stamp| {
            counted = match epoch {
                Some(epoch) => epoch,
                None => epoch::bind(private, &index.key, &index.root, stamp)?,
            };
            Ok(counted)
        })?;
        self.epoch = counted;
        self.records = Some(records);
        Ok(owner)
    }
}
