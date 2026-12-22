//! The two directories an export is served from, opened once. Everything
//! below works from these descriptors and never from the volume root's path, so
//! a process can serve an export whose path it cannot reach.
use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use std::{fs::File, io, path::Path};

/// One export's volume root, as descriptors.
pub(crate) struct VolumeRoot {
    /// The client tree, `v000`.
    pub(crate) tree: File,
    /// The server's own files: the key, the recovery records and the
    /// revocation marker.
    pub(crate) private: File,
}

impl VolumeRoot {
    /// Open both under `root`, a directory reached without any symlink.
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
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
        })
    }
}
