//! Names: publishing, removing, linking and renaming. A directory is opened
//! for its flush before the change, so the only failure after a change is the
//! flush's own. The catalog of routes follows each change.

use super::objects::{readable, unstage_flags};
use super::*;
use crate::status::{EXIST, NOTSUPP};
use catalog::Route;
use glidenfs_state::Undo;
use rustix::{fs::RenameFlags, io::Errno};

/// Whether removing this name removes the object's last one.
fn last_link(dir: &File, name: &[u8]) -> Result<bool> {
    let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(stat.st_nlink == 1 || fs::FileType::from_raw_mode(stat.st_mode).is_dir())
}

/// The directories a change to the names at `a` and `b` must flush: one when
/// both are in the same directory.
fn parents(a: &At<Server>, b: &At<Server>) -> Result<[Option<File>; 2]> {
    let other = (a.dir != b.dir).then(|| readable(&b.pin)).transpose()?;
    Ok([Some(readable(&a.pin)?), other])
}

fn route(at: &At<Server>) -> Route {
    Route::new(&at.dir, &at.name)
}

impl Volume {
    // The steps after a namespace change took effect: fault seam and catalog
    // updates. The change is on the file system and cannot be taken back, so an
    // error reply would tell the client it did not happen, and a retry would act
    // on a changed namespace (fail loud: it happened exactly once, or it failed
    // and was cleaned up). The catalog is a cache of routes for cold handles. If
    // its update failed it may disagree with the disk, so the entries of the
    // `affected` objects are dropped: the next LOOKUP registers the routes it
    // reads from the disk, and a cold handle of one is STALE until then. The
    // failure is reported with a count (`catalog_repairs`), never returned.
    pub(super) fn after_effect(
        &self,
        op: &str,
        affected: &[ObjectId],
        steps: impl FnOnce(&mut catalog::Catalog) -> Result<()>,
        point: Option<durable::fault::Point>,
    ) {
        let fault = point.map_or(Ok(()), |point| {
            durable::fault::hit(point).map_err(Status::from)
        });
        let result = fault.and_then(|()| steps(&mut *lock(&self.catalog)?));
        let Err(status) = result else { return };
        let repaired = lock(&self.catalog).map(|mut catalog| {
            for id in affected {
                catalog.forget(id);
            }
        });
        let count = self.catalog_repairs.fetch_add(1, Ordering::Relaxed) + 1;
        crate::report::report(format_args!(
            "catalog_repairs={count}: {op} took effect; the handle catalog was not updated \
             ({status:?}); entries dropped: {}",
            repaired.is_ok()
        ));
    }

    /// Give a built object its name, never replacing one.
    pub(super) fn publish(
        &self,
        at: &At<Server>,
        staged: Option<&[u8]>,
        data: Option<&data::Descriptor>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let flushable = readable(&at.pin)?;
        let (id, inode) = match args {
            Args::Create(make) => make.made,
            Args::Open(opening) => opening.made,
            _ => None,
        }
        .ok_or(SERVERFAULT)?;
        let name = route(at);
        lock(&self.catalog)?.reserve(name.clone())?;
        let made = match (staged, data) {
            (Some(staged), _) => fs::renameat_with(
                &**at.pin,
                staged,
                &**at.pin,
                &at.name[..],
                RenameFlags::NOREPLACE,
            ),
            (None, Some(data)) => {
                let path = format!("/proc/self/fd/{}", data.as_raw_fd());
                fs::linkat(
                    fs::CWD,
                    path,
                    &**at.pin,
                    &at.name[..],
                    AtFlags::SYMLINK_FOLLOW,
                )
            }
            (None, None) => Err(Errno::IO),
        };
        if let Err(e) = made {
            lock(&self.catalog)?.unreserve(&name);
            return Err(e.into());
        }
        self.after_effect("CREATE", &[id], |c| c.remember(&id, inode, name), None);
        self.writeback.sync(&flushable)?;
        Ok(Done::Ok)
    }

    pub(super) fn discard(&self, at: &At<Server>, directory: bool) -> Outcome {
        if let Err(e) = fs::unlinkat(&**at.pin, &at.name[..], unstage_flags(directory)) {
            crate::report::report(format_args!("a staged object was left for startup: {e}"));
            return Err(e.into());
        }
        Ok(Done::Ok)
    }

    pub(super) fn undo(&self, undo: &Undo<Server>) -> Outcome {
        match undo {
            Undo::Unlink { at, directory } => {
                let flushable = readable(&at.pin)?;
                let made = self.pin_name(&at.pin, &at.name)?.id;
                fs::unlinkat(&**at.pin, &at.name[..], unstage_flags(*directory))?;
                self.after_effect("undo", &[made], |c| c.unlink(&made, &route(at)), None);
                self.writeback.sync(&flushable)?;
            }
            Undo::RenameBack { now, was } => {
                let flushable = parents(now, was)?;
                let moved = self.pin_name(&now.pin, &now.name)?;
                let (id, inode) = (moved.id, moved.metadata.ino());
                fs::renameat_with(
                    &**now.pin,
                    &now.name[..],
                    &**was.pin,
                    &was.name[..],
                    RenameFlags::NOREPLACE,
                )?;
                self.after_effect(
                    "undo",
                    &[id],
                    |c| {
                        c.unlink(&id, &route(now))?;
                        c.remember(&id, inode, route(was))
                    },
                    None,
                );
                for dir in flushable.iter().flatten() {
                    self.writeback.sync(dir)?;
                }
            }
        }
        Ok(Done::Ok)
    }

    pub(super) fn link(&self, object: &File, at: &At<Server>, args: &mut Args<'_, '_>) -> Outcome {
        let Args::Link(id) = *args else {
            return Err(SERVERFAULT.into());
        };
        // linkat through a pin follows a symlink, so a link to the symlink
        // itself cannot be made without CAP_DAC_READ_SEARCH.
        let metadata = object.metadata()?;
        if metadata.is_symlink() {
            return Err(NOTSUPP.into());
        }
        let flushable = readable(&at.pin)?;
        let name = route(at);
        lock(&self.catalog)?.reserve(name.clone())?;
        let path = format!("/proc/self/fd/{}", object.as_raw_fd());
        if let Err(e) = fs::linkat(
            fs::CWD,
            path,
            &**at.pin,
            &at.name[..],
            AtFlags::SYMLINK_FOLLOW,
        ) {
            lock(&self.catalog)?.unreserve(&name);
            // The source is held, so ENOENT means its last name is gone: the
            // object no longer exists (RFC 8881 §15.1.2.7).
            return Err(if e == Errno::NOENT {
                STALE.into()
            } else {
                e.into()
            });
        }
        self.after_effect(
            "LINK",
            &[id],
            |c| c.remember(&id, metadata.ino(), name),
            Some(durable::fault::Point::Linked),
        );
        self.writeback.sync(&flushable)?;
        Ok(Done::Ok)
    }

    pub(super) fn remove(
        &self,
        at: &At<Server>,
        directory: bool,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::Names(seen) = args else {
            return Err(SERVERFAULT.into());
        };
        let (victim, _) = seen.0[0].ok_or(SERVERFAULT)?;
        let flushable = readable(&at.pin)?;
        let last = last_link(&at.pin, &at.name)?;
        fs::unlinkat(&**at.pin, &at.name[..], unstage_flags(directory))?;
        self.after_effect(
            "REMOVE",
            &[victim],
            |c| c.unlink(&victim, &route(at)),
            Some(durable::fault::Point::Unlinked),
        );
        self.writeback.sync(&flushable)?;
        Ok(Done::Gone { last })
    }

    pub(super) fn rename(
        &self,
        from: &At<Server>,
        to: &At<Server>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::Names(seen) = args else {
            return Err(SERVERFAULT.into());
        };
        let (moved, inode) = seen.0[0].ok_or(SERVERFAULT)?;
        let victim = seen.0[1].map(|(id, _)| id);
        let flushable = parents(to, from)?;
        let replaced = match victim {
            Some(_) => Some(last_link(&to.pin, &to.name)?),
            None => None,
        };
        // Both parents are directories and both names single components, so
        // these errors are an incompatible replacement (§18.26.3).
        fs::renameat(&**from.pin, &from.name[..], &**to.pin, &to.name[..]).map_err(
            |e| match e {
                Errno::ISDIR | Errno::NOTDIR | Errno::NOTEMPTY => Failure::from(EXIST),
                other => other.into(),
            },
        )?;
        #[cfg(test)]
        crate::nfs::seam::during_rename();
        let affected = [moved, victim.unwrap_or(moved)];
        self.after_effect(
            "RENAME",
            &affected,
            |c| {
                if let Some(victim) = victim {
                    c.unlink(&victim, &route(to))?;
                }
                c.unlink(&moved, &route(from))?;
                c.remember(&moved, inode, route(to))
            },
            Some(durable::fault::Point::Renamed),
        );
        for dir in flushable.iter().flatten() {
            self.writeback.sync(dir)?;
        }
        Ok(replaced.map_or(Done::Ok, |last| Done::Gone { last }))
    }
}
