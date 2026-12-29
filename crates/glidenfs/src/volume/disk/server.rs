//! What the server opens and does for itself. No request's user is asked.
use super::*;
use crate::status::ACCESS;
use name_to_handle_at::{FileHandle, open_by_handle_at};
use rustix::fs::RenameFlags;
use std::cell::Cell;

/// The pin of what `name` shows in `dir`.
pub(in crate::volume) fn lookup(
    who: &AsServer,
    dir: &File,
    name: &[u8],
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    who.run(|| pin_child(dir, name, uncached))
}

/// The directory `..` names, to prove where a pinned one is.
pub(in crate::volume) fn parent(who: &AsServer, dir: &File) -> rustix::io::Result<File> {
    who.run(|| {
        let fd = fs::openat2(
            dir,
            c"..",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            PARENT,
        )?;
        Ok(fd.into())
    })
}

/// A directory opened so that it can be flushed.
pub(in crate::volume) fn flushable(who: &AsServer, dir: &File) -> Result<File> {
    who.run(|| open_dir(dir))
}

/// A regular file opened only to be flushed.
pub(in crate::volume) fn open_to_flush(who: &AsServer, pin: &File, access: u32) -> Result<File> {
    who.run(|| regular(pin, access))
}

/// The writeback witness: a description of the file, open before the write it
/// speaks for. The server cannot open a file made with a mode that admits no
/// writer, so it then shares the description of `held`, the open that made it:
/// Linux reports a writeback error once to each description opened before the
/// failure, and any fsync that hears one fences the export. `None` when none
/// can be had, and the write is made stable.
pub(in crate::volume) fn witness(
    who: &AsServer,
    pin: &File,
    held: Option<&data::Descriptor>,
) -> Option<File> {
    who.run(|| match regular(pin, 2) {
        Ok(file) => Some(file),
        Err(ACCESS) => held
            .filter(|held| held.made_read_only())?
            .try_clone()
            .map_err(|e| {
                crate::report::report(format_args!("no writeback witness, writing stably: {e}"));
            })
            .ok(),
        Err(e) => {
            crate::report::report(format_args!(
                "no writeback witness, writing stably: {}",
                e.0
            ));
            None
        }
    })
}

/// A file opened to be flushed with no witness: for writing, or for reading
/// where its mode admits no writer.
pub(in crate::volume) fn open_to_commit(who: &AsServer, pin: &File) -> Result<File> {
    who.run(|| match regular(pin, 2) {
        Err(ACCESS) => regular(pin, 1),
        other => other,
    })
}

/// Remove what an unfinished create left under private names in the directory
/// `name` shows in `dir`: no client was ever told of it, and no create runs in
/// a directory that is being removed or replaced. A directory among them is
/// empty, since nothing is made inside one before it is published.
pub(in crate::volume) fn remove_private(
    who: &AsServer,
    dir: &File,
    name: &[u8],
) -> rustix::io::Result<()> {
    who.run(|| {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let here = fs::openat2(dir, name, flags, Mode::empty(), RESOLVE)?;
        let mut left = Vec::new();
        for entry in fs::Dir::read_from(&here)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if private(name) {
                left.push((name.to_vec(), entry.file_type() == fs::FileType::Directory));
            }
        }
        for (name, directory) in left {
            let flags = if directory {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            fs::unlinkat(&here, name.as_slice(), flags)?;
            crate::report::report(format_args!(
                "removed a private name left by an unfinished create"
            ));
        }
        Ok(())
    })
}

/// Take back a name the server itself made: a staged one, or an undone change.
pub(in crate::volume) fn unlink(
    who: &AsServer,
    dir: &File,
    name: &[u8],
    flags: AtFlags,
) -> rustix::io::Result<()> {
    who.run(|| fs::unlinkat(dir, name, flags))
}

/// Undo a rename.
pub(in crate::volume) fn rename_back(
    who: &AsServer,
    (from, name): (&File, &[u8]),
    (to, newname): (&File, &[u8]),
) -> rustix::io::Result<()> {
    who.run(|| fs::renameat_with(from, name, to, newname, RenameFlags::NOREPLACE))
}

/// A status of what `name` shows in `dir`, the name itself for a symlink: to
/// count a last link.
pub(in crate::volume) fn stat(
    who: &AsServer,
    dir: &File,
    name: &[u8],
) -> rustix::io::Result<fs::Stat> {
    who.run(|| fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW))
}

/// The names of `file`'s extended attributes, into `list`.
pub(in crate::volume) fn attribute_names(
    who: &AsServer,
    file: &File,
    list: &mut [u8],
) -> rustix::io::Result<usize> {
    who.run(|| fs::listxattr(proc_path(file), list))
}

/// The value of one extended attribute, which needs read permission.
pub(in crate::volume) fn attribute(
    who: &AsServer,
    file: &File,
    name: &str,
    value: &mut [u8],
) -> rustix::io::Result<usize> {
    who.run(|| fs::getxattr(proc_path(file), name, value))
}

/// The data of a file its user may not open for this access but may still use:
/// the owner's allowance, or execute counting as read. The caller's right was
/// checked first.
pub(in crate::volume) fn open_allowed(who: &AsServer, pin: &File, access: u32) -> Result<File> {
    who.run(|| regular(pin, access))
}

/// The object the ext4 handle `native` names on the file system of `mount`,
/// as a descriptor that only names it. The call asks for CAP_DAC_READ_SEARCH
/// in the host's user namespace, which a confined thread has only as the
/// volume's root, and looks at no permission of any directory: the caller
/// proves where what it gets lies, and whose it is.
pub(in crate::volume) fn open_by_handle(
    who: &AsServer,
    mount: &File,
    native: &[u8; object::NATIVE],
) -> io::Result<File> {
    let handle = FileHandle {
        handle_type: object::EXT4_HANDLE,
        handle: native.to_vec(),
    };
    #[cfg(any(test, feature = "fixture"))]
    let _search = identity::FixtureSearch::raise()?;
    who.run(|| {
        open_by_handle_at(mount, &handle, libc::O_PATH | libc::O_CLOEXEC).map(File::from)
    })
}
