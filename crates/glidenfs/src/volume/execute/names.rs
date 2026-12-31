//! Names: publishing, removing, linking and renaming. A directory is opened
//! for its flush before the change, so the only failure after a change is the
//! flush's own.

use super::*;
use crate::status::EXIST;
use crate::volume::staged::unstage_flags;
use glidenfs_state::Undo;
use rustix::io::Errno;

/// Whether removing this name removes the object's last one.
fn last_link(dir: &File, name: &[u8]) -> Result<bool> {
    let stat = disk::server::stat(&AsServer::server(), dir, name)?;
    Ok(stat.st_nlink == 1 || fs::FileType::from_raw_mode(stat.st_mode).is_dir())
}

/// The directories a change to the names at `a` and `b` must flush: one when
/// both are in the same directory.
fn parents(a: &At<Server>, b: &At<Server>) -> Result<[Option<File>; 2]> {
    let server = AsServer::server();
    let open = |at: &At<Server>| disk::server::flushable(&server, &at.pin);
    let other = (a.dir != b.dir).then(|| open(b)).transpose()?;
    Ok([Some(open(a)?), other])
}

/// Remove `name`, and with it what an unfinished create left under private
/// names in the directory it names, which no client was ever told of.
fn clearing_leftovers<T>(
    dir: &File,
    name: &[u8],
    mut change: impl FnMut() -> std::result::Result<T, Errno>,
) -> std::result::Result<T, Errno> {
    match change() {
        Err(Errno::NOTEMPTY) => {
            disk::server::remove_private(&AsServer::server(), dir, name)?;
            change()
        }
        done => done,
    }
}

impl Volume {
    /// Give a built object its name, never replacing one.
    pub(super) fn publish(
        &self,
        who: &AsCaller<'_>,
        at: &At<Server>,
        staged: Option<&[u8]>,
        data: Option<&data::Descriptor>,
    ) -> Outcome {
        let flushable = disk::server::flushable(&AsServer::server(), &at.pin)?;
        let made = match (staged, data) {
            (Some(staged), _) => disk::caller::rename_new(who, &at.pin, staged, &at.name),
            (None, Some(data)) => disk::caller::link(who, data, &at.pin, &at.name),
            (None, None) => Err(Errno::IO),
        };
        made?;
        if let Some(staged) = staged {
            self.unstaged(staged);
        }
        self.writeback.sync(&flushable)?;
        Ok(Done::Ok)
    }

    pub(super) fn discard(&self, server: &AsServer, at: &At<Server>, directory: bool) -> Outcome {
        if let Err(e) = disk::server::unlink(server, &at.pin, &at.name, unstage_flags(directory)) {
            crate::report::report(format_args!("a staged object was left for startup: {e}"));
            return Err(e.into());
        }
        self.unstaged(&at.name);
        Ok(Done::Ok)
    }

    pub(super) fn undo(&self, server: &AsServer, undo: &Undo<Server>) -> Outcome {
        match undo {
            Undo::Unlink { at, directory } => {
                let flushable = disk::server::flushable(server, &at.pin)?;
                disk::server::unlink(server, &at.pin, &at.name, unstage_flags(*directory))?;
                self.writeback.sync(&flushable)?;
            }
            Undo::RenameBack { now, was } => {
                let flushable = parents(now, was)?;
                disk::server::rename_back(server, (&now.pin, &now.name), (&was.pin, &was.name))?;
                for dir in flushable.iter().flatten() {
                    self.writeback.sync(dir)?;
                }
            }
        }
        Ok(Done::Ok)
    }

    pub(super) fn link(&self, who: &AsCaller<'_>, object: &File, at: &At<Server>) -> Outcome {
        let flushable = disk::server::flushable(&AsServer::server(), &at.pin)?;
        let metadata = Self::metadata(object)?;
        // Its one name may be the hidden one a deleted file is kept under for
        // an owner's opens: it has no name, and is given none.
        if metadata.nlink() == 1 && self.is_kept(metadata.ino())? {
            return Err(STALE.into());
        }
        if let Err(e) = disk::caller::link(who, object, &at.pin, &at.name) {
            // The source is held, so ENOENT means its last name is gone: the
            // object no longer exists (RFC 8881 §15.1.2.7).
            return Err(if e == Errno::NOENT {
                STALE.into()
            } else {
                e.into()
            });
        }
        self.writeback.sync(&flushable)?;
        Ok(Done::Ok)
    }

    pub(super) fn remove(&self, who: &AsCaller<'_>, at: &At<Server>, directory: bool) -> Outcome {
        let flushable = disk::server::flushable(&AsServer::server(), &at.pin)?;
        let last = last_link(&at.pin, &at.name)?;
        clearing_leftovers(&at.pin, &at.name, || {
            disk::caller::unlink(who, &at.pin, &at.name, unstage_flags(directory))
        })?;
        self.writeback.sync(&flushable)?;
        Ok(Done::Gone { last })
    }

    pub(super) fn rename(
        &self,
        who: &AsCaller<'_>,
        from: &At<Server>,
        to: &At<Server>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::Names { second, .. } = *args else {
            return Err(SERVERFAULT.into());
        };
        let flushable = parents(to, from)?;
        let replaced = match second {
            true => Some(last_link(&to.pin, &to.name)?),
            false => None,
        };
        // Both parents are directories and both names single components, so
        // these errors are an incompatible replacement (§18.26.3).
        clearing_leftovers(&to.pin, &to.name, || {
            disk::caller::rename(who, (&from.pin, &from.name), (&to.pin, &to.name))
        })
        .map_err(|e| match e {
            Errno::ISDIR | Errno::NOTDIR | Errno::NOTEMPTY => Failure::from(EXIST),
            other => other.into(),
        })?;
        if let Args::Names { folder_moved, .. } = args {
            // Before anything below can fail: it has moved. One not told is
            // taken for a folder.
            *folder_moved = disk::server::stat(&AsServer::server(), &to.pin, &to.name)
                .map_or(true, |stat| {
                    fs::FileType::from_raw_mode(stat.st_mode).is_dir()
                });
        }
        crate::seam::during_rename();
        for dir in flushable.iter().flatten() {
            self.writeback.sync(dir)?;
        }
        Ok(replaced.map_or(Done::Ok, |last| Done::Gone { last }))
    }
}
