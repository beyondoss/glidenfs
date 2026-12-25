//! No private name of one server run outlives it. An object that needs more
//! than one call to be whole is made under a private name and renamed; the
//! name is recorded first (`disk::staging`), and the next start removes what
//! is recorded before it serves anyone. It holds the lock on the tree by then,
//! so no name it finds is one a server is still building.
use super::*;
use crate::identity::{As, Identity};
use crate::status::STALE;
use glidenfs_state::STAGED_PREFIX;
use rustix::io::Errno;
use rustix::io::Errno;

/// A private name no other create has.
pub(super) fn staged_name() -> Result<Vec<u8>> {
    let mut name = STAGED_PREFIX.to_vec();
    name.extend_from_slice(format!("{:016x}", u64::from_be_bytes(random()?)).as_bytes());
    Ok(name)
}

impl Volume {
    /// Record `name`, about to be made by `who` in the folder `dir`. Without
    /// recovery state there is no later start of this export to tell.
    pub(super) fn staging<I: Identity>(
        &self,
        who: &As<I>,
        dir: ObjectId,
        name: &[u8],
    ) -> Result<()> {
        match &self.recovery {
            Some(index) => Ok(index.staging.note(who, &dir, name)?),
            None => Ok(()),
        }
    }

    /// `name` was renamed or removed, or never made.
    pub(super) fn unstaged(&self, name: &[u8]) {
        if let Some(index) = &self.recovery {
            index.staging.forget(name);
        }
    }

    /// Remove every private name an earlier run recorded. One that cannot be
    /// removed keeps its record and is tried again at the next start; a record
    /// folder that cannot be made or read leaves creates that stage to fail,
    /// and the export serves.
    pub(super) fn clear_staged(&self) {
        let Some(index) = &self.recovery else {
            return;
        };
        let records = match index.staging.recorded() {
            Ok(records) => records,
            Err(e) => {
                crate::report::report(format_args!("staged names not cleared: {e}"));
                return;
            }
        };
        for (dir, name) in records {
            match self.clear(&dir, &name) {
                Ok(()) => self.unstaged(&name),
                Err(e) => crate::report::report(format_args!(
                    "a staged object of an earlier run is left: {e}"
                )),
            }
        }
    }

    /// Remove `name` from the folder whose handle is `dir`, if both are there.
    fn clear(&self, dir: &[u8], name: &[u8]) -> io::Result<()> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "not a record of a staged name");
        let native = object::verified(&self.identity_key, dir).ok_or_else(invalid)?;
        // The server's other private names are not staged ones.
        if !name.starts_with(STAGED_PREFIX) || name == entry::kept_folder_name() {
            return Err(invalid());
        }
        let refused = |status: Status| io::Error::other(format!("status {}", status.0));
        let folder = match self.reopen(&native) {
            Ok(folder) if *folder.id == *dir => folder.file,
            // The folder is gone, and nothing was left in it.
            Ok(_) | Err(STALE) => return Ok(()),
            Err(status) => return Err(refused(status)),
        };
        let server = AsServer::server();
        let flags = match disk::server::stat(&server, &folder, name) {
            Ok(stat) => unstage_flags(fs::FileType::from_raw_mode(stat.st_mode).is_dir()),
            // Renamed or removed: the record is an old one.
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        disk::server::unlink(&server, &folder, name, flags)?;
        crate::report::report(format_args!("removed a staged object an earlier run left"));
        Ok(())
    }
}

/// How `unlinkat` removes a staged object.
pub(super) fn unstage_flags(directory: bool) -> AtFlags {
    if directory {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    }
}

#[cfg(all(test, feature = "fixture"))]
mod tests;
