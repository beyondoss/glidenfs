//! What the server opens and does for itself. No request's user is asked.
use super::*;
use rustix::fs::RenameFlags;
use std::cell::Cell;

/// The pin of what `name` shows in `dir`: a cold handle found again by its
/// route, and undo.
pub(in crate::volume) fn lookup(
    _: &ForServer,
    dir: &File,
    name: &[u8],
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    pin_child(dir, name, uncached)
}

/// The directory `..` names, to prove where a pinned one is.
pub(in crate::volume) fn parent(_: &ForServer, dir: &File) -> rustix::io::Result<File> {
    let fd = fs::openat2(
        dir,
        c"..",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        PARENT,
    )?;
    Ok(fd.into())
}

/// A directory opened so that it can be flushed.
pub(in crate::volume) fn flushable(_: &ForServer, dir: &File) -> Result<File> {
    open_dir(dir)
}

/// A regular file opened only to be flushed.
pub(in crate::volume) fn open_to_flush(_: &ForServer, pin: &File, access: u32) -> Result<File> {
    regular(pin, access)
}

/// The writeback witness: a description of the file, open before the write it
/// speaks for. `None` when none can be had, and the write is made stable.
pub(in crate::volume) fn witness(_: &ForServer, pin: &File) -> Option<File> {
    regular(pin, 2).ok()
}

/// Take back a name the server itself made: a staged one, or an undone change.
pub(in crate::volume) fn unlink(
    _: &ForServer,
    dir: &File,
    name: &[u8],
    flags: AtFlags,
) -> rustix::io::Result<()> {
    fs::unlinkat(dir, name, flags)
}

/// Undo a rename.
pub(in crate::volume) fn rename_back(
    _: &ForServer,
    (from, name): (&File, &[u8]),
    (to, newname): (&File, &[u8]),
) -> rustix::io::Result<()> {
    fs::renameat_with(from, name, to, newname, RenameFlags::NOREPLACE)
}
