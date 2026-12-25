//! No private name of one server run outlives it. An object that needs more
//! than one call to be whole is made under a private name and renamed; the
//! name is recorded first (`disk::staging`), and the next start removes what
//! is recorded before it serves anyone. It holds the lock on the tree by then,
//! so no name it finds is one a server is still building.
use super::*;
use crate::identity::{As, Identity};
use crate::status::STALE;
use glidenfs_state::STAGED_PREFIX;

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
    /// read or removed keeps its record for the next start: a create takes
    /// only a slot that holds no record. Where the record folder cannot be
    /// made, creates that stage fail. The export serves either way.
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

    /// The folder whose handle is `dir`, if it is still there: one that is
    /// gone had nothing left in it. The export's root is never reopened.
    fn staged_in(&self, native: &[u8; object::NATIVE], dir: &[u8]) -> io::Result<Option<File>> {
        if *self.root.id == *dir {
            return self.root.file.try_clone().map(Some);
        }
        match self.reopen(native) {
            Ok(folder) if *folder.id == *dir => Ok(Some(folder.file)),
            Ok(_) | Err(STALE) => Ok(None),
            Err(status) => Err(io::Error::other(format!("status {}", status.0))),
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
        let Some(folder) = self.staged_in(&native, dir)? else {
            return Ok(());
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
