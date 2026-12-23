//! What a file object says about itself, as the ownership program carries it.
use crate::{
    codec::Xdr,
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

impl FileType {
    /// The type `number` names.
    pub fn from_wire(number: u32) -> Result<Self> {
        Ok(match number {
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

/// nfstime4 (RFC 8881 §3.3.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Time {
    /// Seconds since 1970.
    pub seconds: i64,
    /// Below 1,000,000,000.
    pub nanos: u32,
}

impl<'a> Xdr<'a> for Time {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.quad(self.seconds.cast_unsigned());
        out.word(self.nanos);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            seconds: x.quad()?.cast_signed(),
            nanos: x.word()?,
        })
    }
}

/// The attributes a program can ask a file system for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attr {
    /// What the object is.
    pub kind: FileType,
    /// The permission bits, with set-id and sticky.
    pub mode: u32,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// Names the object has.
    pub links: u32,
    /// Bytes of data.
    pub size: u64,
    /// Bytes of storage.
    pub used: u64,
    /// The device a special file stands for.
    pub device: (u32, u32),
    /// The inode number.
    pub fileid: u64,
    /// The change attribute (§5.8.1.4).
    pub change: u64,
    /// Last access.
    pub accessed: Time,
    /// Last change of data.
    pub modified: Time,
    /// Last change of metadata.
    pub changed: Time,
}

impl<'a> Xdr<'a> for Attr {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.words(&[self.kind as u32, self.mode, self.uid, self.gid, self.links]);
        out.quad(self.size);
        out.quad(self.used);
        out.words(&[self.device.0, self.device.1]);
        out.quad(self.fileid);
        out.quad(self.change);
        self.accessed.encode(out)?;
        self.modified.encode(out)?;
        self.changed.encode(out)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            kind: FileType::from_wire(x.word()?)?,
            mode: x.word()?,
            uid: x.word()?,
            gid: x.word()?,
            links: x.word()?,
            size: x.quad()?,
            used: x.quad()?,
            device: (x.word()?, x.word()?),
            fileid: x.quad()?,
            change: x.quad()?,
            accessed: Time::decode(x)?,
            modified: Time::decode(x)?,
            changed: Time::decode(x)?,
        })
    }
}
