//! What a file object says about itself, as the ownership program carries it.
use crate::{
    codec::{Xdr, record},
    status::BAD_XDR,
    xdr::{Input, Output, Result},
};

/// nfs_ftype4 (RFC 8881 §3.2): the discriminant is the number on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileType {
    /// A regular file.
    #[default]
    Regular = 1,
    /// A directory.
    Directory = 2,
    /// A block device.
    Block = 3,
    /// A character device.
    Character = 4,
    /// A symbolic link.
    Symlink = 5,
    /// A socket.
    Socket = 6,
    /// A named pipe.
    Fifo = 7,
}

impl<'a> Xdr<'a> for FileType {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.word(*self as u32);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(match x.word()? {
            1 => Self::Regular,
            2 => Self::Directory,
            3 => Self::Block,
            4 => Self::Character,
            5 => Self::Symlink,
            6 => Self::Socket,
            7 => Self::Fifo,
            _ => return Err(BAD_XDR),
        })
    }
}

record! {
    /// nfstime4 (RFC 8881 §3.3.1).
    #[derive(Copy, Default)]
    Time {
        /// Seconds since 1970, two's complement.
        seconds: u64,
        /// Below 1,000,000,000.
        nanos: u32,
    }
}

record! {
    /// The attributes a program can ask a file system for.
    #[derive(Copy, Default)]
    Attr {
        /// What the object is.
        kind: FileType,
        /// The permission bits, with set-id and sticky.
        mode: u32,
        /// The owner.
        uid: u32,
        /// The group.
        gid: u32,
        /// Names the object has.
        links: u32,
        /// Bytes of data.
        size: u64,
        /// Bytes of storage.
        used: u64,
        /// The major number of the device a special file stands for.
        major: u32,
        /// Its minor number.
        minor: u32,
        /// The inode number.
        fileid: u64,
        /// The change attribute (§5.8.1.4).
        change: u64,
        /// Last access.
        accessed: Time,
        /// Last change of data.
        modified: Time,
        /// Last change of metadata.
        changed: Time,
    }
}
