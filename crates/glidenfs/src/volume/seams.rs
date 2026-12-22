//! What a dispatcher test reads and breaks in an export that no request can.
use super::*;
use crate::export::Export;
use crate::status::{IO, SERVERFAULT};

impl Export {
    /// The handle of `name` in the export root.
    fn child_for_test(&self, name: &[u8]) -> Result<execute::Pinned> {
        self.volume.pin_name(&self.volume.root.file, name)
    }

    /// Bound the resident table to `limit` objects besides the root.
    pub(crate) fn set_handle_limit(&self, limit: usize) {
        self.core
            .state_for_test(|state| state.set_handle_limit_for_test(limit));
    }

    /// Whether unstable writes of `name` wait for a flush.
    pub(crate) fn pending_for_test(&self, name: &[u8]) -> Result<bool> {
        let id = self.child_for_test(name)?.id;
        Ok(self.core.state_for_test(|state| state.pending_for_test(id)))
    }

    /// Swap `name`'s pending witness for an O_PATH descriptor, so that the
    /// next flush of what it has written fails.
    pub(crate) fn break_witness_for_test(&self, name: &[u8]) -> Result<()> {
        let pinned = self.child_for_test(name)?;
        let broken = data::Descriptor::pin(pinned.file);
        let done = self
            .core
            .state_for_test(|state| state.set_witness_for_test(pinned.id, broken));
        if done { Ok(()) } else { Err(SERVERFAULT) }
    }
}

impl Volume {
    /// The access check of the next COMMIT on this export fails with `errno`.
    pub(crate) fn fail_next_commit_reopen(&self, errno: rustix::io::Errno) -> Result<()> {
        let replaced = lock(&self.commit_fault)?.replace(errno);
        assert!(replaced.is_none(), "a fault is already armed");
        Ok(())
    }

    /// Dirty one page of the export's file system and flush the whole of it,
    /// as SETATTR does for an object `fsync` cannot reach.
    pub(crate) fn dirty_and_sync_export_for_test(&self) -> io::Result<()> {
        let fd = fs::openat(
            &self.root.file,
            "dirty",
            OFlags::WRONLY | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        io::Write::write_all(&mut File::from(fd), &[0xa5; 1 << 16])?;
        self.writeback
            .sync_filesystem(&self.root.file)
            .map_err(|_| io::Error::other(format!("syncfs failed: {}", IO.0)))
    }

    /// Open the export root as a directory descriptor the way the namespace
    /// operations do: (is a directory, close-on-exec).
    pub(crate) fn root_directory_descriptor(&self) -> Result<(bool, bool)> {
        let dir = disk::server::flushable(&AsServer::server(), &self.root.file)?;
        let flags = rustix::io::fcntl_getfd(&dir)?;
        Ok((
            dir.metadata()?.is_dir(),
            flags.contains(rustix::io::FdFlags::CLOEXEC),
        ))
    }
}
