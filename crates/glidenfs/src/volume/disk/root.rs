//! The two directories an export is served from, opened once. Everything
//! below works from these descriptors and never from the volume root's path, so
//! a process can serve an export whose path it cannot reach.
use crate::{identity::Owned, volume::Opener};
use rustix::fs::{self, Mode, OFlags};
use std::{fs::File, io, os::fd::AsFd};

/// One export's volume root, as descriptors.
pub(crate) struct VolumeRoot {
    /// The client tree, `v000`.
    pub(crate) tree: File,
    /// The server's own files: the key and the recovery records.
    pub(crate) private: File,
    /// The volume's open helper. An unconfined fixture has none and starts
    /// its own when it first needs one.
    pub(crate) opener: Option<Opener>,
    /// The export's identity settings, in a confined process.
    pub(crate) owned: Option<Owned>,
}

impl VolumeRoot {
    /// Open both under `root`, a directory reached without any symlink, as the
    /// fixture's unconfined server does.
    #[cfg(any(test, feature = "fixture"))]
    pub(crate) fn open(root: &std::path::Path) -> io::Result<Self> {
        use rustix::fs::ResolveFlags;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let private = fs::openat2(
            fs::CWD,
            root,
            flags,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let tree = fs::openat(&private, "v000", flags | OFlags::NOFOLLOW, Mode::empty())?;
        Ok(Self {
            tree: tree.into(),
            private: private.into(),
            opener: None,
            owned: None,
        })
    }

    /// Open both directories again through the two mounts the preparation
    /// program handed over, as this process's own identity, so the lock taken
    /// on the tree is this process's alone.
    pub(crate) fn within(tree: impl AsFd, private: impl AsFd) -> io::Result<Self> {
        Ok(Self {
            tree: reopen(tree)?,
            private: reopen(private)?,
            opener: None,
            owned: None,
        })
    }
}

/// The directory behind `mount`, opened for reading.
pub(crate) fn reopen(mount: impl AsFd) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(fs::openat(mount, ".", flags, Mode::empty())?.into())
}
