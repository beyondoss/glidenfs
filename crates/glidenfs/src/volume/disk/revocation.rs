//! A terminal cutoff belongs to the storage root, independent of how a
//! later launcher names, authenticates or addresses the export.
use super::AsPrivate;
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use std::{fs::File, io};

const MARKER: &str = ".glidenfs-revoked";

pub(crate) struct Directory {
    file: File,
    on: AsPrivate,
}

impl Directory {
    /// The cutoff in the already open volume root `private`.
    pub(crate) fn of(private: &File) -> io::Result<Self> {
        Ok(Self {
            file: private.try_clone()?,
            on: AsPrivate::private(),
        })
    }

    #[cfg(any(test, feature = "fixture"))]
    pub(crate) fn open(root: &std::path::Path) -> io::Result<Self> {
        let on = AsPrivate::private();
        let file = on.run(|| {
            fs::openat2(
                fs::CWD,
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
        })?;
        Ok(Self {
            file: file.into(),
            on,
        })
    }

    pub(crate) fn revoked(&self) -> io::Result<bool> {
        let found = self
            .on
            .run(|| fs::statat(&self.file, MARKER, AtFlags::SYMLINK_NOFOLLOW));
        match found {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

impl Directory {
    /// The cutoff directory is this server's and no one else may write it.
    /// For a confined process this is all: the preparation program checked
    /// that it lies on the volume's own filesystem.
    #[cfg(feature = "krb5i")]
    pub(crate) fn require_private(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let metadata = self.file.metadata()?;
        if metadata.uid() != super::identity::private_uid() || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::other("unsafe recovery directory permissions"));
        }
        Ok(())
    }

    #[cfg(feature = "krb5i")]
    pub(crate) fn require_local_volume(&self) -> io::Result<()> {
        self.require_private()?;
        // Do not acknowledge a persistent cutoff on a disposable parent mount.
        self.on.run(|| {
            fs::openat2(
                &self.file,
                "v000",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )
        })?;
        Ok(())
    }

    pub(crate) fn persist(&self) -> io::Result<()> {
        self.on.run(|| {
            use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
            let flags = OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
            let created = fs::openat2(
                &self.file,
                MARKER,
                flags | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                Mode::RUSR | Mode::WUSR,
                resolve,
            );
            let marker = match created {
                Ok(fd) => {
                    #[cfg(all(test, feature = "krb5i"))]
                    crate::seam::site(crate::seam::Site::Marker(std::os::fd::AsFd::as_fd(&fd)));
                    // Test seam: a crash here leaves a marker with the creation mode.
                    crate::volume::hit_fault(crate::volume::FaultPoint::MarkerCreated)?;
                    fs::fchmod(&fd, Mode::RUSR | Mode::WUSR)?;
                    File::from(fd)
                }
                Err(rustix::io::Errno::EXIST) => {
                    // A previous process may have died before syncing. Pin and
                    // validate the inode before any operation that opens it for I/O.
                    let pin = File::from(fs::openat2(
                        &self.file,
                        MARKER,
                        flags | OFlags::PATH,
                        Mode::empty(),
                        resolve,
                    )?);
                    let metadata = pin.metadata()?;
                    if !metadata.is_file()
                        || metadata.nlink() != 1
                        || metadata.len() != 0
                        || metadata.mode() & 0o7777 != 0o600
                        || metadata.uid() != super::identity::private_uid()
                    {
                        return Err(io::Error::other("invalid revocation marker"));
                    }
                    File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?
                }
                Err(error) => return Err(error.into()),
            };
            marker.sync_all()?;
            self.file.sync_all()
        })
    }
}
