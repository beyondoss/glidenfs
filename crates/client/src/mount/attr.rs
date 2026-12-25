//! Attributes and errors in the guest kernel's words.
use crate::{fuse::reply::Stat, nfs, tree};
use glidenfs_kernels::ownership::NodeId;
use glidenfs_wire::{
    attr::{Attr, FileType},
    errno::errno,
};
use rustix::io::Errno;

/// The type bits of `st_mode`.
fn type_bits(kind: FileType) -> u32 {
    match kind {
        FileType::Regular => 0o100_000,
        FileType::Directory => 0o040_000,
        FileType::Symlink => 0o120_000,
        FileType::Block => 0o060_000,
        FileType::Character => 0o020_000,
        FileType::Socket => 0o140_000,
        FileType::Fifo => 0o010_000,
    }
}

/// `d_type`, which is the type bits shifted down.
pub(super) fn entry_type(kind: FileType) -> u32 {
    type_bits(kind) >> 12
}

/// A device number as `fuse_attr` carries it (`new_encode_dev`).
fn device(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

/// A device number of MKNOD, back to its two halves.
pub(super) fn split_device(rdev: u32) -> (u32, u32) {
    ((rdev >> 8) & 0xfff, (rdev & 0xff) | ((rdev >> 12) & !0xff))
}

/// `stat` of `node`.
pub(super) fn stat(node: NodeId, attr: &Attr) -> Stat {
    Stat {
        ino: tree::ino(node),
        size: attr.size,
        blocks: attr.used.div_ceil(512),
        times: [attr.accessed, attr.modified, attr.changed],
        mode: type_bits(attr.kind) | (attr.mode & 0o7777),
        nlink: attr.links,
        uid: attr.uid,
        gid: attr.gid,
        rdev: device(attr.major, attr.minor),
    }
}

/// What a program is told when the client could not do what it asked.
pub(super) fn error(error: &nfs::Error) -> Errno {
    match error {
        nfs::Error::Status { status, .. } => errno(*status),
        nfs::Error::NotOpen => Errno::BADF,
        nfs::Error::Interrupted => Errno::INTR,
        nfs::Error::Unkept(nfs::Unkept::Opens) => Errno::NFILE,
        nfs::Error::Unkept(nfs::Unkept::Locks) => Errno::NOLCK,
        nfs::Error::Unkept(nfs::Unkept::Write(_)) => Errno::NOSPC,
        nfs::Error::Indeterminate
        | nfs::Error::Unreachable(_)
        | nfs::Error::Later
        | nfs::Error::NotRun
        | nfs::Error::Lost
        | nfs::Error::Malformed(_)
        | nfs::Error::Protocol(_) => Errno::IO,
    }
}
