//! Work done for a request's user: every check here is that user's.
use super::*;
use rustix::{fs::Access, fs::RenameFlags, io::Errno};
use std::cell::Cell;

/// LOOKUP: search `dir` for `name`. `uncached` as in [`open_at`].
pub(in crate::volume) fn lookup(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    who.run(|| pin_child(dir, name, uncached))
}

/// LOOKUPP: the directory `..` names.
pub(in crate::volume) fn parent(
    who: &AsCaller<'_>,
    dir: &File,
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    who.run(|| pin_parent(dir, uncached))
}

/// OPEN, and every I/O or check that needs a data descriptor of its own.
pub(in crate::volume) fn open(who: &AsCaller<'_>, pin: &File, access: u32) -> Result<File> {
    who.run(|| regular(pin, access))
}

/// Another descriptor of an object this request made or is changing.
pub(in crate::volume) fn reopen_for(who: &AsCaller<'_>, file: &File, access: u32) -> Result<File> {
    who.run(|| reopen(file, access))
}

/// READDIR: the directory, to be listed. Listing needs read permission only,
/// so a directory the user may not search is opened by its own descriptor,
/// not as its `.`.
pub(in crate::volume) fn list(who: &AsCaller<'_>, dir: &File) -> Result<File> {
    who.run(|| {
        Ok(File::from(fs::openat(
            fs::CWD,
            proc_path(dir),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?))
    })
}

/// SETATTR and CREATE: give what `pin` names (a symlink itself) an owner and
/// group. The kernel decides who may.
pub(in crate::volume) fn chown(
    who: &AsCaller<'_>,
    pin: &File,
    owner: Option<u32>,
    group: Option<u32>,
) -> rustix::io::Result<()> {
    // EINVAL, the kernel's own answer for an id its namespace does not map.
    let host = |id: Option<u32>| match id {
        Some(id) => identity::host_id(id).map(Some).ok_or(Errno::INVAL),
        None => Ok(None),
    };
    let (owner, group) = (host(owner)?, host(group)?);
    who.run_keeping_setgid(|| {
        fs::chownat(
            pin,
            c"",
            owner.map(rustix::process::Uid::from_raw),
            group.map(rustix::process::Gid::from_raw),
            AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        )
    })
}

/// ACCESS: whether the user has `mode` on what `pin` names. rustix `accessat`
/// rejects EMPTY_PATH, so this follows our own procfs magic link. EACCESS:
/// the effective ids decide.
pub(in crate::volume) fn may(
    who: &AsCaller<'_>,
    pin: &File,
    mode: Access,
) -> rustix::io::Result<()> {
    who.run(|| fs::accessat(fs::CWD, proc_path(pin).as_str(), mode, AtFlags::EACCESS))
}

/// Whether the user may make a name in `dir`, asked before anything is staged.
pub(in crate::volume) fn may_create_in(who: &AsCaller<'_>, dir: &File) -> Result<()> {
    who.run(|| {
        Ok(fs::accessat(
            dir,
            c".",
            Access::WRITE_OK | Access::EXEC_OK,
            AtFlags::EACCESS,
        )?)
    })
}

/// A file with no name yet, in `dir`.
pub(in crate::volume) fn tmpfile(who: &AsCaller<'_>, dir: &File, mode: Mode) -> Result<File> {
    who.run(|| {
        Ok(File::from(fs::openat2(
            dir,
            c".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            mode,
            RESOLVE,
        )?))
    })
}

/// The file `name`, made new, open for `access` (1 reads, 2 writes). A name
/// that is there, a symbolic link too, is `EXIST`.
pub(in crate::volume) fn create_new(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    mode: Mode,
    access: u32,
) -> rustix::io::Result<File> {
    let access = match access {
        1 => OFlags::RDONLY,
        2 => OFlags::WRONLY,
        _ => OFlags::RDWR,
    };
    let flags = access | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    who.run(|| Ok(File::from(fs::openat2(dir, name, flags, mode, RESOLVE)?)))
}

pub(in crate::volume) fn mkdir(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    mode: Mode,
) -> rustix::io::Result<()> {
    who.run(|| fs::mkdirat(dir, name, mode))
}

pub(in crate::volume) fn symlink(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    target: &[u8],
) -> rustix::io::Result<()> {
    who.run(|| fs::symlinkat(target, dir, name))
}

pub(in crate::volume) fn mknod(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    kind: fs::FileType,
    mode: Mode,
) -> rustix::io::Result<()> {
    who.run(|| fs::mknodat(dir, name, kind, mode, 0))
}

/// Change the mode of a pinned non-symlink. O_PATH cannot be passed to
/// fchmod, and opening a FIFO or socket for data is never part of a metadata
/// update.
pub(in crate::volume) fn chmod(who: &AsCaller<'_>, pin: &File, mode: Mode) -> std::io::Result<()> {
    who.run_keeping_setgid(|| {
        fs::chmodat(fs::CWD, proc_path(pin), mode, AtFlags::empty()).map_err(Into::into)
    })
}

pub(in crate::volume) fn fchmod(
    who: &AsCaller<'_>,
    file: &File,
    mode: Mode,
) -> rustix::io::Result<()> {
    who.run_keeping_setgid(|| fs::fchmod(file, mode))
}

/// Set the times of what `pin` names, the symlink itself for one.
///
/// A Linux client's ftruncate(2) asks for the modification time alone, by the
/// server's clock, with the size or, when the size does not change, without
/// it. Write permission is enough for that over NFS (RFC 8881 §18.30.4:
/// "Changing the size of a file with SETATTR indirectly changes the
/// time_modify and change attributes"), but utimensat(2) asks for ownership
/// unless both times are "now". So a writer who does not own the file asks for
/// both, which the kernel checks against write permission; the access time
/// moves too.
pub(in crate::volume) fn set_times(
    who: &AsCaller<'_>,
    pin: &File,
    times: &fs::Timestamps,
) -> rustix::io::Result<()> {
    let set = |times: &fs::Timestamps| {
        fs::utimensat(
            pin,
            c"",
            times,
            AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        )
    };
    let now = times.last_modification;
    let modification_only =
        times.last_access.tv_nsec == fs::UTIME_OMIT && now.tv_nsec == fs::UTIME_NOW;
    who.run(|| match set(times) {
        Err(Errno::PERM) if modification_only => set(&fs::Timestamps {
            last_access: now,
            last_modification: now,
        }),
        done => done,
    })
}

/// Give `object` the name `name` in `dir`: LINK, and the publication of a
/// file made by [`tmpfile`]. Following the `/proc` link stops at the object
/// `object` holds, so a pinned symbolic link is linked itself, not its target.
pub(in crate::volume) fn link(
    who: &AsCaller<'_>,
    object: &File,
    dir: &File,
    name: &[u8],
) -> rustix::io::Result<()> {
    who.run(|| {
        fs::linkat(
            fs::CWD,
            proc_path(object),
            dir,
            name,
            AtFlags::SYMLINK_FOLLOW,
        )
    })
}

/// Publish a staged name, never replacing one.
pub(in crate::volume) fn rename_new(
    who: &AsCaller<'_>,
    dir: &File,
    staged: &[u8],
    name: &[u8],
) -> std::result::Result<(), Errno> {
    who.run(|| fs::renameat_with(dir, staged, dir, name, RenameFlags::NOREPLACE))
}

pub(in crate::volume) fn rename(
    who: &AsCaller<'_>,
    (from, name): (&File, &[u8]),
    (to, newname): (&File, &[u8]),
) -> std::result::Result<(), Errno> {
    who.run(|| fs::renameat(from, name, to, newname))
}

pub(in crate::volume) fn unlink(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    flags: AtFlags,
) -> rustix::io::Result<()> {
    who.run(|| fs::unlinkat(dir, name, flags))
}

/// A status of what `name` shows in `dir`, the name itself for a symlink.
pub(in crate::volume) fn statx_name(
    who: &AsCaller<'_>,
    dir: &File,
    name: &[u8],
    want: fs::StatxFlags,
) -> rustix::io::Result<fs::Statx> {
    who.run(|| fs::statx(dir, name, AtFlags::SYMLINK_NOFOLLOW, want))
}

/// A pin of a file this request made and no name shows yet.
pub(in crate::volume) fn pin_staged(who: &AsCaller<'_>, staged: &File) -> Result<File> {
    who.run(|| {
        Ok(File::from(fs::openat(
            fs::CWD,
            proc_path(staged),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )?))
    })
}

/// Give a staged file the empty attribute `name`.
pub(in crate::volume) fn set_mark(
    who: &AsCaller<'_>,
    staged: &File,
    name: &str,
) -> rustix::io::Result<()> {
    who.run(|| fs::fsetxattr(staged, name, &[], fs::XattrFlags::CREATE))
}

/// Set the times of a file this request made, by its descriptor.
pub(in crate::volume) fn set_staged_times(
    who: &AsCaller<'_>,
    staged: &File,
    times: &fs::Timestamps,
) -> rustix::io::Result<()> {
    who.run(|| fs::futimens(staged, times))
}
