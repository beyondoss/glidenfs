//! Private state outside v000, written under the export lock. Only the
//! committed name is authoritative across interrupted replacements.
//!
//! A save overwrites the staged file in place and exchanges the two names, so
//! it needs no new inode or directory entry: clients may have left none. The
//! blocks come from ext4's reserve, which the preparation program gives to
//! the private id.
use super::AsPrivate;
use super::checked::{self as fs, AtFlags, Mode, OFlags, RenameFlags, ResolveFlags};
use std::{
    fs::File,
    io::{self, Write},
    os::unix::fs::MetadataExt,
};

pub(crate) mod fault;

/// The contents of a record that has been made and holds nothing.
pub(crate) const NONE: &[u8; 8] = b"GNFSNONE";

/// An error on one of the server's files, which says which.
#[derive(Debug)]
struct Named {
    file: &'static str,
    source: io::Error,
}

impl std::fmt::Display for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.file, self.source)
    }
}

impl std::error::Error for Named {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// `source` with the name of the private file it happened on.
pub(super) fn named(file: &'static str) -> impl FnOnce(io::Error) -> io::Error {
    move |source| io::Error::new(source.kind(), Named { file, source })
}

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

    pub(crate) fn replace(
        &self,
        name: &'static str,
        temp: &'static str,
        bytes: &[u8],
    ) -> io::Result<()> {
        self.stage(name, temp, bytes)?;
        fault::staged(temp)?;
        self.publish(name, temp)
    }

    /// Make `name`, holding [`NONE`], and `temp` if either is missing: no
    /// later save then needs an inode or a directory entry.
    pub(crate) fn provision(&self, name: &'static str, temp: &'static str) -> io::Result<()> {
        if self.existing(name, OFlags::PATH)?.is_none() {
            self.replace(name, temp, NONE)?;
        }
        if self.existing(temp, OFlags::PATH)?.is_none() {
            self.stage(name, temp, NONE)?;
        }
        Ok(())
    }

    /// Write and sync the new contents under `temp`. Nothing is visible
    /// under `name` until [`Self::publish`].
    pub(crate) fn stage(&self, name: &str, temp: &'static str, bytes: &[u8]) -> io::Result<()> {
        self.existing(name, OFlags::PATH)?;
        let old = self.existing(temp, OFlags::PATH)?;
        self.write(temp, old.is_some(), bytes).map_err(named(temp))
    }

    fn write(&self, temp: &str, exists: bool, bytes: &[u8]) -> io::Result<()> {
        let length = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        self.on.run(|| {
            #[cfg(test)]
            crate::seam::site(crate::seam::Site::StageBefore);
            let flags = OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let mut file = if exists {
                // `temp` may be the file `name` showed before the last
                // exchange. That exchange must be on disk before its old file
                // is written over. No planted fault: only a server stopped
                // between an exchange and its directory sync leaves one
                // unsynced, and seeing that takes a kill there and then a cut
                // between this data's write and the journal commit, which
                // verify/powercut does not make.
                self.file.sync_all()?;
                File::from(fs::openat(&self.file, temp, flags, Mode::empty())?)
            } else {
                let new = flags | OFlags::CREATE | OFlags::EXCL;
                let mode = Mode::RUSR | Mode::WUSR;
                let file = File::from(fs::openat(&self.file, temp, new, mode)?);
                // A restrictive umask can remove owner access. Set the exact
                // mode only on the new exclusive descriptor, never on
                // preexisting state.
                fs::fchmod(&file, mode)?;
                file
            };
            #[cfg(test)]
            crate::seam::site(crate::seam::Site::Staged(std::os::fd::AsFd::as_fd(&file)));
            private(&file)?;
            file.write_all(bytes)?;
            file.set_len(length)?;
            file.sync_all()
        })
    }

    /// The extended attribute `attribute` of `name`; `None` when either is
    /// absent or it is not `N` bytes.
    pub(crate) fn attribute<const N: usize>(
        &self,
        name: &str,
        attribute: &str,
    ) -> io::Result<Option<[u8; N]>> {
        let Some(file) = self.existing(name, OFlags::RDONLY)? else {
            return Ok(None);
        };
        self.on.run(|| {
            let mut value = [0; N];
            match fs::fgetxattr(&file, attribute, &mut value) {
                Ok(n) if n == N => Ok(Some(value)),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "an attribute of the wrong length",
                )),
                Err(rustix::io::Errno::NODATA) => Ok(None),
                Err(e) => Err(e.into()),
            }
        })
    }

    /// Make the empty file `name` if it is not there, on disk on return. An
    /// attribute set on it later needs no inode and no directory entry.
    pub(crate) fn create(&self, name: &str) -> io::Result<()> {
        if self.existing(name, OFlags::PATH)?.is_some() {
            return self.sync();
        }
        self.on.run(|| {
            let mode = Mode::RUSR | Mode::WUSR;
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let file = File::from(fs::openat(&self.file, name, flags, mode)?);
            fs::fchmod(&file, mode)?;
            file.sync_all()?;
            self.file.sync_all()
        })
    }

    /// Every name in the directory.
    pub(crate) fn names(&self) -> io::Result<Vec<String>> {
        self.on.run(|| {
            let mut names = Vec::new();
            for entry in fs::entries(&self.file)? {
                if let Ok(name) = entry?.file_name().to_str() {
                    names.push(name.to_owned());
                }
            }
            Ok(names)
        })
    }

    /// Set `attribute` of the file `name`, which is there. A file system that
    /// keeps the order of its metadata operations, as ext4 does, has this
    /// before anything done after it; `sync` has it on disk on return.
    pub(crate) fn set_attribute(
        &self,
        name: &str,
        attribute: &str,
        value: &[u8],
        sync: bool,
    ) -> io::Result<()> {
        let file = self
            .existing(name, OFlags::RDONLY)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        self.on.run(|| {
            fs::fsetxattr(&file, attribute, value, fs::XattrFlags::empty())?;
            if sync {
                file.sync_all()?;
            }
            Ok(())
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

    /// Sync the directory: what its names show is then what a crash leaves.
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.on.run(|| self.file.sync_all())
    }

    /// Atomically put the staged `temp` under `name`, keeping what `name`
    /// showed under `temp`, then sync the directory.
    pub(crate) fn publish(&self, name: &'static str, temp: &str) -> io::Result<()> {
        self.on
            .run(|| {
                let exchange = RenameFlags::EXCHANGE;
                match fs::renameat_with(&self.file, temp, &self.file, name, exchange) {
                    // The first save of `name`.
                    Err(rustix::io::Errno::NOENT) => {
                        fs::renameat(&self.file, temp, &self.file, name)?;
                    }
                    done => done?,
                }
                self.file.sync_all()
            })
            .map_err(named(name))
    }
}
