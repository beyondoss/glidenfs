//! Private state outside v000, written under the export lock. Only the
//! committed name is authoritative across interrupted replacements.
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use std::{
    fs::File,
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub(crate) mod fault;

pub(crate) struct Directory(File);

fn private(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
        || m.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a private recovery file, mode 0600",
        ));
    }
    Ok(())
}

impl Directory {
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        // Test seam: a power loss while the backing store replays its log.
        fault::hit(fault::Point::Attach)?;
        let dir = File::from(fs::openat2(
            fs::CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?);
        Ok(Self(dir))
    }

    pub(crate) fn existing(&self, name: &str, flags: OFlags) -> io::Result<Option<File>> {
        let file = match fs::openat2(
            &self.0,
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
        if self.existing(temp, OFlags::PATH)?.is_some() {
            // A previous process stopped before publishing the new file.
            fs::unlinkat(&self.0, temp, AtFlags::empty())?;
        }
        #[cfg(test)]
        crate::nfs::seam::site(crate::nfs::seam::Site::StageBefore);
        let mut file = File::from(fs::openat(
            &self.0,
            temp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        #[cfg(test)]
        crate::nfs::seam::site(crate::nfs::seam::Site::Staged(std::os::fd::AsFd::as_fd(
            &file,
        )));
        // A restrictive umask can remove owner access. Set the exact mode
        // only on the new exclusive descriptor, never on preexisting state.
        fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        private(&file)?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    /// Atomically replace `name` with the staged `temp`, then sync the directory.
    pub(crate) fn publish(&self, name: &str, temp: &str) -> io::Result<()> {
        fs::renameat(&self.0, temp, &self.0, name)?;
        self.0.sync_all()
    }
}
