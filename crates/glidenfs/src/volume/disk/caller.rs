//! Work done for a request's user: every check here is that user's.
use super::*;
use rustix::{fs::Access, fs::RenameFlags, io::Errno};
use std::cell::Cell;

/// LOOKUP: search `dir` for `name`. `uncached` as in [`open_at`].
pub(in crate::volume) fn lookup(
    _: &ForCaller<'_>,
    dir: &File,
    name: &[u8],
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    pin_child(dir, name, uncached)
}

/// LOOKUPP: the directory `..` names.
pub(in crate::volume) fn parent(
    _: &ForCaller<'_>,
    dir: &File,
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    pin_parent(dir, uncached)
}

/// OPEN, and every I/O or check that needs a data descriptor of its own.
pub(in crate::volume) fn open(_: &ForCaller<'_>, pin: &File, access: u32) -> Result<File> {
    regular(pin, access)
}

/// Another descriptor of an object this request made or is changing.
pub(in crate::volume) fn reopen_for(_: &ForCaller<'_>, file: &File, access: u32) -> Result<File> {
    reopen(file, access)
}

/// READDIR: the directory, to be listed.
pub(in crate::volume) fn list(_: &ForCaller<'_>, dir: &File) -> Result<File> {
    open_dir(dir)
}

/// ACCESS: whether the user has `mode` on what `pin` names. rustix `accessat`
/// rejects EMPTY_PATH, so this follows our own procfs magic link. EACCESS:
/// the effective ids decide.
pub(in crate::volume) fn may(
    _: &ForCaller<'_>,
    pin: &File,
    mode: Access,
) -> rustix::io::Result<()> {
    fs::accessat(fs::CWD, proc_path(pin).as_str(), mode, AtFlags::EACCESS)
}

/// Whether the user may make a name in `dir`, asked before anything is staged.
pub(in crate::volume) fn may_create_in(_: &ForCaller<'_>, dir: &File) -> Result<()> {
    Ok(fs::accessat(
        dir,
        c".",
        Access::WRITE_OK | Access::EXEC_OK,
        AtFlags::EACCESS,
    )?)
}

/// A file with no name yet, in `dir`.
pub(in crate::volume) fn tmpfile(_: &ForCaller<'_>, dir: &File) -> Result<File> {
    Ok(File::from(fs::openat2(
        dir,
        c".",
        OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
        RESOLVE,
    )?))
}

pub(in crate::volume) fn mkdir(
    _: &ForCaller<'_>,
    dir: &File,
    name: &[u8],
    mode: Mode,
) -> rustix::io::Result<()> {
    fs::mkdirat(dir, name, mode)
}

pub(in crate::volume) fn symlink(
    _: &ForCaller<'_>,
    dir: &File,
    name: &[u8],
    target: &[u8],
) -> rustix::io::Result<()> {
    fs::symlinkat(target, dir, name)
}

pub(in crate::volume) fn mknod(
    _: &ForCaller<'_>,
    dir: &File,
    name: &[u8],
    kind: fs::FileType,
    mode: Mode,
) -> rustix::io::Result<()> {
    fs::mknodat(dir, name, kind, mode, 0)
}

/// Change the mode of a pinned non-symlink. O_PATH cannot be passed to
/// fchmod, and opening a FIFO or socket for data is never part of a metadata
/// update.
pub(in crate::volume) fn chmod(_: &ForCaller<'_>, pin: &File, mode: Mode) -> std::io::Result<()> {
    fs::chmodat(fs::CWD, proc_path(pin), mode, AtFlags::empty()).map_err(Into::into)
}

pub(in crate::volume) fn fchmod(
    _: &ForCaller<'_>,
    file: &File,
    mode: Mode,
) -> rustix::io::Result<()> {
    fs::fchmod(file, mode)
}

/// Set the times of what `pin` names, the symlink itself for one.
pub(in crate::volume) fn set_times(
    _: &ForCaller<'_>,
    pin: &File,
    times: &fs::Timestamps,
) -> rustix::io::Result<()> {
    fs::utimensat(
        pin,
        c"",
        times,
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
    )
}

/// Give `object` the name `name` in `dir`: LINK, and the publication of a
/// file made by [`tmpfile`].
pub(in crate::volume) fn link(
    _: &ForCaller<'_>,
    object: &File,
    dir: &File,
    name: &[u8],
) -> rustix::io::Result<()> {
    fs::linkat(
        fs::CWD,
        proc_path(object),
        dir,
        name,
        AtFlags::SYMLINK_FOLLOW,
    )
}

/// Publish a staged name, never replacing one.
pub(in crate::volume) fn rename_new(
    _: &ForCaller<'_>,
    dir: &File,
    staged: &[u8],
    name: &[u8],
) -> std::result::Result<(), Errno> {
    fs::renameat_with(dir, staged, dir, name, RenameFlags::NOREPLACE)
}

pub(in crate::volume) fn rename(
    _: &ForCaller<'_>,
    (from, name): (&File, &[u8]),
    (to, newname): (&File, &[u8]),
) -> std::result::Result<(), Errno> {
    fs::renameat(from, name, to, newname)
}

pub(in crate::volume) fn unlink(
    _: &ForCaller<'_>,
    dir: &File,
    name: &[u8],
    flags: AtFlags,
) -> rustix::io::Result<()> {
    fs::unlinkat(dir, name, flags)
}
