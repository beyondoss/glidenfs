//! The calls that carry out one change of a holder's log, under the server's
//! own authority: the holder has decided that the program may.
use super::*;
use crate::status::INVAL;
use rustix::fs::{Gid, RenameFlags, Timestamps, Uid};

pub(in crate::volume) enum Staged<'a> {
    Folder,
    Symlink(&'a [u8]),
    Special(fs::FileType),
}

/// A file with no name yet, so that none ever names half of one.
pub(in crate::volume) fn unnamed(who: &AsServer, dir: &File) -> Result<File> {
    who.run(|| {
        let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
        Ok(fs::openat(dir, c".", flags, Mode::RUSR | Mode::WUSR)?.into())
    })
}

/// Give `file`, which has no name yet or a private one, the attribute
/// `name`.
pub(in crate::volume) fn attribute(
    who: &AsServer,
    file: &File,
    name: &str,
    value: &[u8],
) -> Result<()> {
    who.run(|| {
        Ok(fs::fsetxattr(
            file,
            name,
            value,
            fs::XattrFlags::CREATE,
        )?)
    })
}

/// Make `what` under the server's private `name`.
pub(in crate::volume) fn stage(
    who: &AsServer,
    dir: &File,
    name: &[u8],
    what: &Staged<'_>,
) -> Result<()> {
    let mode = Mode::RWXU;
    who.run(|| {
        match *what {
            Staged::Folder => fs::mkdirat(dir, name, mode)?,
            Staged::Symlink(target) => fs::symlinkat(target, dir, name)?,
            Staged::Special(kind) => fs::mknodat(dir, name, kind, mode, 0)?,
        }
        Ok(())
    })
}

/// Give `object` the name `name`, never over another.
pub(in crate::volume) fn link(
    who: &AsServer,
    object: &File,
    dir: &File,
    name: &[u8],
) -> Result<()> {
    who.run(|| {
        let from = proc_path(object);
        Ok(fs::linkat(
            fs::CWD,
            from,
            dir,
            name,
            AtFlags::SYMLINK_FOLLOW,
        )?)
    })
}

pub(in crate::volume) fn rename(
    who: &AsServer,
    (from, name): (&File, &[u8]),
    (to, newname): (&File, &[u8]),
    flags: RenameFlags,
) -> Result<()> {
    who.run(|| Ok(fs::renameat_with(from, name, to, newname, flags)?))
}

/// The names in the directory `dir` pins.
pub(in crate::volume) fn names(who: &AsServer, dir: &File) -> Result<Vec<Vec<u8>>> {
    let dir = super::server::flushable(who, dir)?;
    who.run(|| {
        let mut names = Vec::new();
        for entry in fs::Dir::read_from(&dir)? {
            let name = entry?.file_name().to_bytes().to_vec();
            if name != b"." && name != b".." {
                names.push(name);
            }
        }
        Ok(names)
    })
}

pub(in crate::volume) fn owner(
    who: &AsServer,
    pin: &File,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<()> {
    // -1 means "leave it" to the kernel and is no id.
    if uid == Some(u32::MAX) || gid == Some(u32::MAX) {
        return Err(INVAL);
    }
    who.run(|| {
        let (uid, gid) = (uid.map(Uid::from_raw), gid.map(Gid::from_raw));
        Ok(fs::chownat(pin, c"", uid, gid, AtFlags::EMPTY_PATH)?)
    })
}

pub(in crate::volume) fn mode(who: &AsServer, pin: &File, mode: u32) -> Result<()> {
    who.run(|| {
        let mode = Mode::from_raw_mode(mode & 0o7777);
        Ok(fs::chmodat(
            fs::CWD,
            proc_path(pin),
            mode,
            AtFlags::empty(),
        )?)
    })
}

pub(in crate::volume) fn times(who: &AsServer, pin: &File, times: &Timestamps) -> Result<()> {
    who.run(|| {
        Ok(fs::utimensat(
            fs::CWD,
            proc_path(pin),
            times,
            AtFlags::empty(),
        )?)
    })
}
