//! `rustix::fs`, with every call that resolves a name or asks a permission
//! checked, in fixture builds, to be made inside [`As::run`]
//! (`identity`). This file alone may make them: `clippy.toml` refuses them
//! everywhere else, the rest of the disk module included.
//!
//! [`As::run`]: crate::identity::As::run
#![allow(clippy::disallowed_methods, reason = "these are the checked calls")]
use rustix::{buffer::Buffer, io, path::Arg};
use std::{
    fs::File,
    os::fd::{AsFd, OwnedFd},
};

pub(crate) use rustix::fs::*;

fn acting() {
    #[cfg(any(test, feature = "fixture"))]
    crate::identity::require_acting();
}

/// Declare each call as rustix has it, checked.
macro_rules! checked {
    ($($name:ident<$($generic:ident: $bound:path),*>($($arg:ident: $type:ty),*) -> $out:ty;)*) => {$(
        pub(crate) fn $name<$($generic: $bound),*>($($arg: $type),*) -> io::Result<$out> {
            acting();
            rustix::fs::$name($($arg),*)
        }
    )*};
}

checked! {
    openat<P: Arg, Fd: AsFd>(dir: Fd, path: P, flags: OFlags, mode: Mode) -> OwnedFd;
    openat2<Fd: AsFd, P: Arg>(dir: Fd, path: P, flags: OFlags, mode: Mode, resolve: ResolveFlags) -> OwnedFd;
    statat<P: Arg, Fd: AsFd>(dir: Fd, path: P, flags: AtFlags) -> Stat;
    statx<P: Arg, Fd: AsFd>(dir: Fd, path: P, flags: AtFlags, mask: StatxFlags) -> Statx;
    mkdirat<P: Arg, Fd: AsFd>(dir: Fd, path: P, mode: Mode) -> ();
    mknodat<P: Arg, Fd: AsFd>(dir: Fd, path: P, kind: FileType, mode: Mode, dev: Dev) -> ();
    symlinkat<P: Arg, Q: Arg, Fd: AsFd>(target: P, dir: Fd, path: Q) -> ();
    linkat<P: Arg, Q: Arg, PFd: AsFd, QFd: AsFd>(from: PFd, path: P, to: QFd, name: Q, flags: AtFlags) -> ();
    renameat<P: Arg, Q: Arg, PFd: AsFd, QFd: AsFd>(from: PFd, path: P, to: QFd, name: Q) -> ();
    renameat_with<P: Arg, Q: Arg, PFd: AsFd, QFd: AsFd>(from: PFd, path: P, to: QFd, name: Q, flags: RenameFlags) -> ();
    unlinkat<P: Arg, Fd: AsFd>(dir: Fd, path: P, flags: AtFlags) -> ();
    accessat<P: Arg, Fd: AsFd>(dir: Fd, path: P, access: Access, flags: AtFlags) -> ();
    chmodat<P: Arg, Fd: AsFd>(dir: Fd, path: P, mode: Mode, flags: AtFlags) -> ();
    utimensat<P: Arg, Fd: AsFd>(dir: Fd, path: P, times: &Timestamps, flags: AtFlags) -> ();
    chownat<P: Arg, Fd: AsFd>(dir: Fd, path: P, owner: Option<Uid>, group: Option<Gid>, flags: AtFlags) -> ();
    fchmod<Fd: AsFd>(file: Fd, mode: Mode) -> ();
    futimens<Fd: AsFd>(file: Fd, times: &Timestamps) -> ();
    fsetxattr<Fd: AsFd, Name: Arg>(file: Fd, name: Name, value: &[u8], flags: XattrFlags) -> ();
}

pub(crate) fn fgetxattr<Fd: AsFd, Name: Arg, Buf: Buffer<u8>>(
    file: Fd,
    name: Name,
    value: Buf,
) -> io::Result<Buf::Output> {
    acting();
    rustix::fs::fgetxattr(file, name, value)
}

pub(crate) fn getxattr<P: Arg, Name: Arg, Buf: Buffer<u8>>(
    path: P,
    name: Name,
    value: Buf,
) -> io::Result<Buf::Output> {
    acting();
    rustix::fs::getxattr(path, name, value)
}

pub(crate) fn listxattr<P: Arg, Buf: Buffer<u8>>(path: P, list: Buf) -> io::Result<Buf::Output> {
    acting();
    rustix::fs::listxattr(path, list)
}

/// [`Dir::read_from`], which opens `.` of `dir`.
pub(crate) fn entries<Fd: AsFd>(dir: Fd) -> io::Result<Dir> {
    acting();
    Dir::read_from(dir)
}

/// Open the object at `path` again.
pub(crate) fn reopen(path: &str, read: bool, write: bool) -> std::io::Result<File> {
    acting();
    std::fs::OpenOptions::new()
        .read(read)
        .write(write)
        .open(path)
}

/// The handle of what `name` shows in `dir`, which takes search permission
/// there unless `flags` name `dir` itself.
pub(crate) fn name_to_handle(
    dir: &File,
    name: &std::path::Path,
    flags: i32,
) -> std::io::Result<name_to_handle_at::FileHandle> {
    if flags & name_to_handle_at::AT_EMPTY_PATH == 0 {
        acting();
    }
    name_to_handle_at::name_to_handle_at(dir, name, flags).map(|(handle, _)| handle)
}
