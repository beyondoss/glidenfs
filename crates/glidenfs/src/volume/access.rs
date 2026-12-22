//! Advisory ACCESS for the effective identity used by filesystem operations.
use super::*;
use crate::status::{INVAL, IO, STALE};
use rustix::{fs::Access, io::Errno};

const READ: u32 = 1;
const LOOKUP: u32 = 2;
const MODIFY: u32 = 4;
const EXTEND: u32 = 8;
const DELETE: u32 = 16;
const EXECUTE: u32 = 32;
const DIRECTORY: u32 = READ | LOOKUP | MODIFY | EXTEND | DELETE;
const FILE: u32 = READ | MODIFY | EXTEND | EXECUTE;

impl Files<'_> {
    pub(super) fn access(&self, requested: u32) -> Result<[u32; 2]> {
        if requested & !(DIRECTORY | FILE) != 0 {
            return Err(INVAL);
        }
        let Handle::Real(id) = *self.handle()? else {
            return Ok([requested & DIRECTORY, requested & (READ | LOOKUP)]);
        };
        let view = self.view(id)?;
        let supported = requested
            & match view.kind {
                ObjectKind::Directory => DIRECTORY,
                ObjectKind::File | ObjectKind::Symlink => FILE,
                ObjectKind::Special => 0,
            };
        if supported == 0 {
            return Ok([0, 0]);
        }
        pinned_access(&view.pin, view.kind, supported)
    }
}

/// What the effective identity may do with what `pin` names, of `supported`.
fn pinned_access(pin: &File, kind: ObjectKind, supported: u32) -> Result<[u32; 2]> {
    // The pinned descriptor identifies the object across renames. rustix
    // accessat rejects EMPTY_PATH. Follow only our own procfs magic link.
    let path = format!("/proc/self/fd/{}", pin.as_raw_fd());
    let allowed = |mode| match fs::accessat(fs::CWD, path.as_str(), mode, AtFlags::EACCESS) {
        Ok(()) => Ok(true),
        Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Ok(false),
        Err(Errno::STALE) => Err(STALE),
        Err(_) => Err(IO),
    };
    let mut granted = 0;
    if supported & READ != 0 && allowed(Access::READ_OK)? {
        granted |= READ;
    }
    let directory = kind == ObjectKind::Directory;
    let writes = supported & (MODIFY | EXTEND | DELETE);
    // Directory updates also need search permission. A file's execute
    // bit is independent of both read and write (RFC 8881 §18.1.3).
    let search = supported & (LOOKUP | EXECUTE) != 0 || (directory && writes != 0);
    if search {
        durable::fault::hit(durable::fault::Point::AccessExec)?;
    }
    let executable = search && allowed(Access::EXEC_OK)?;
    if executable {
        granted |= supported & (LOOKUP | EXECUTE);
    }
    if writes != 0 && (!directory || executable) && allowed(Access::WRITE_OK)? {
        granted |= writes;
        if writes & (MODIFY | DELETE) != 0 {
            durable::fault::hit(durable::fault::Point::AccessAppend)?;
            let stat = fs::statx(pin, c"", AtFlags::EMPTY_PATH, fs::StatxFlags::empty()).map_err(
                |err| {
                    // APPEND decides whether MODIFY and DELETE are granted.
                    // An unknown answer must not grant either.
                    crate::report::report(format_args!("statx for ACCESS failed: {err}"));
                    IO
                },
            )?;
            if stat.stx_attributes.contains(fs::StatxAttributes::APPEND) {
                granted &= !(MODIFY | DELETE);
            }
        }
    }
    Ok([supported, granted])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn access_tracks_the_pinned_inode_through_rename() -> Result<()> {
        let name = format!("glidenfs-access-{:x}", u64::from_be_bytes(random()?));
        let path = std::env::temp_dir().join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let run = || -> Result<()> {
            let volume = Volume::new(&path)?;
            let original = path.join("file");
            let moved = path.join("moved");
            std::fs::write(&original, [])?;
            let pin = volume.pin_name(&volume.root.file, b"file")?.file;
            std::fs::rename(&original, &moved)?;
            std::fs::write(&original, [])?;
            for mode in [0, 0o100, 0o200, 0o400, 0o600] {
                std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(mode))?;
                let read = File::open(&moved).is_ok();
                let write = OpenOptions::new().write(true).open(&moved).is_ok();
                let mask = READ | MODIFY | EXTEND;
                let expected = (u32::from(read) * READ) | (u32::from(write) * (MODIFY | EXTEND));
                assert_eq!(
                    pinned_access(&pin, ObjectKind::File, mask)?,
                    [mask, expected]
                );
            }
            std::os::unix::fs::symlink("missing", path.join("link"))?;
            let link = volume.pin_name(&volume.root.file, b"link")?.file;
            assert_eq!(
                pinned_access(&link, ObjectKind::Symlink, READ)?,
                [READ, READ]
            );
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(path)?;
        result
    }
}
