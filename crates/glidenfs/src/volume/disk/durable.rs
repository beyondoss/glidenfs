//! Private state outside v000, written under the export lock. Only the
//! committed name is authoritative across interrupted replacements.
use super::AsPrivate;
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use std::{
    fs::File,
    io::{self, Write},
    os::unix::fs::MetadataExt,
};

pub(crate) mod fault;

/// A directory of the server's own files, reached only as their owner.
pub(crate) struct Directory {
    file: File,
    on: AsPrivate,
}

fn private(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
        || m.uid() != super::identity::private_uid()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a private recovery file, mode 0600",
        ));
    }
    Ok(())
}

impl Directory {
    pub(crate) fn of(private: &File) -> io::Result<Self> {
        // Test seam: a power loss while the backing store replays its log.
        fault::hit(fault::Point::Attach)?;
        Ok(Self {
            file: private.try_clone()?,
            on: AsPrivate::private(),
        })
    }

    pub(crate) fn existing(&self, name: &str, flags: OFlags) -> io::Result<Option<File>> {
        self.on.run(|| {
            let file = match fs::openat2(
                &self.file,
                name,
                flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
            ) {
                Ok(fd) => File::from(fd),
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            private(&file)?;
            Ok(Some(file))
        })
    }

    pub(crate) fn replace(&self, name: &str, temp: &str, bytes: &[u8]) -> io::Result<()> {
        self.stage(name, temp, bytes)?;
        fault::staged(temp)?;
        self.publish(name, temp)
    }

    /// Write and sync the new contents under `temp`. Nothing is visible
    /// under `name` until [`Self::publish`].
    pub(crate) fn stage(&self, name: &str, temp: &str, bytes: &[u8]) -> io::Result<()> {
        self.existing(name, OFlags::PATH)?;
        let old = self.existing(temp, OFlags::PATH)?;
        self.on.run(|| {
            if old.is_some() {
                // A previous process stopped before publishing the new file.
                fs::unlinkat(&self.file, temp, AtFlags::empty())?;
            }
            #[cfg(test)]
            crate::seam::site(crate::seam::Site::StageBefore);
            let mut file = File::from(fs::openat(
                &self.file,
                temp,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::RUSR | Mode::WUSR,
            )?);
            #[cfg(test)]
            crate::seam::site(crate::seam::Site::Staged(std::os::fd::AsFd::as_fd(&file)));
            // A restrictive umask can remove owner access. Set the exact mode
            // only on the new exclusive descriptor, never on preexisting state.
            fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
            private(&file)?;
            file.write_all(bytes)?;
            file.sync_all()
        })
    }

    /// Remove `name` if it is there, then sync the directory either way: an
    /// earlier removal may not have reached the disk.
    pub(crate) fn remove(&self, name: &str) -> io::Result<()> {
        self.on.run(|| {
            match fs::unlinkat(&self.file, name, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
            self.file.sync_all()
        })
    }

    /// Atomically replace `name` with the staged `temp`, then sync the directory.
    pub(crate) fn publish(&self, name: &str, temp: &str) -> io::Result<()> {
        self.on.run(|| {
            fs::renameat(&self.file, temp, &self.file, name)?;
            self.file.sync_all()
        })
    }
}
