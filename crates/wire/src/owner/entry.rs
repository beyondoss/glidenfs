//! One change a holder made, as it sends it and as it keeps it on its disk.
use super::TARGET_SIZE;
use crate::{
    attr::{FileType, Time},
    codec::{FH_SIZE, NAME_SIZE, TRANSFER, Xdr},
    status::BAD_XDR,
    xdr::{Input, Output, Result},
};

/// RFC 5531 §8.2: the most supplementary groups AUTH_SYS carries.
const GROUPS: usize = 16;

/// The program's user, whom the server runs a change as.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// User ID.
    pub uid: u32,
    /// Group ID.
    pub gid: u32,
    /// Supplementary groups, at most 16.
    pub groups: Vec<u32>,
}

impl<'a> Xdr<'a> for Caller {
    fn encode(&self, out: &mut Output) -> Result<()> {
        if self.groups.len() > GROUPS {
            return Err(BAD_XDR);
        }
        out.words(&[self.uid, self.gid]);
        // discard: TryFromIntError carries no information; at most 16 above
        out.word(u32::try_from(self.groups.len()).map_err(|_| BAD_XDR)?);
        out.words(&self.groups);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        let (uid, gid) = (x.word()?, x.word()?);
        let count = x.word()?;
        if usize::try_from(count).map_or(true, |n| n > GROUPS) {
            return Err(BAD_XDR);
        }
        let groups = (0..count).map(|_| x.word()).collect::<Result<_>>()?;
        Ok(Self { uid, gid, groups })
    }
}

/// An object a change names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object<'a> {
    /// By its NFS filehandle.
    Handle(&'a [u8]),
    /// The one the holder's entry at this position created.
    Created(u64),
}

impl<'a> Xdr<'a> for Object<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        match *self {
            Self::Handle(handle) => {
                out.word(0);
                out.opaque(handle)
            }
            Self::Created(seq) => {
                out.word(1);
                out.quad(seq);
                Ok(())
            }
        }
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        match x.word()? {
            0 => Ok(Self::Handle(x.opaque(FH_SIZE)?)),
            1 => Ok(Self::Created(x.quad()?)),
            _ => Err(BAD_XDR),
        }
    }
}

/// What a create makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum New<'a> {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link to this text.
    Symlink(&'a [u8]),
    /// A named pipe.
    Fifo,
    /// A socket.
    Socket,
    /// A block device, major and minor.
    Block(u32, u32),
    /// A character device, major and minor.
    Character(u32, u32),
}

impl<'a> Xdr<'a> for New<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        match *self {
            Self::File => out.word(FileType::Regular as u32),
            Self::Directory => out.word(FileType::Directory as u32),
            Self::Symlink(target) => {
                out.word(FileType::Symlink as u32);
                return out.opaque(target);
            }
            Self::Fifo => out.word(FileType::Fifo as u32),
            Self::Socket => out.word(FileType::Socket as u32),
            Self::Block(major, minor) => out.words(&[FileType::Block as u32, major, minor]),
            Self::Character(major, minor) => {
                out.words(&[FileType::Character as u32, major, minor]);
            }
        }
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(match FileType::from_wire(x.word()?)? {
            FileType::Regular => Self::File,
            FileType::Directory => Self::Directory,
            FileType::Symlink => Self::Symlink(x.opaque(TARGET_SIZE)?),
            FileType::Fifo => Self::Fifo,
            FileType::Socket => Self::Socket,
            FileType::Block => Self::Block(x.word()?, x.word()?),
            FileType::Character => Self::Character(x.word()?, x.word()?),
        })
    }
}

/// A time to set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetTime {
    /// The server's clock.
    Server,
    /// This one.
    Client(Time),
}

impl<'a> Xdr<'a> for SetTime {
    fn encode(&self, out: &mut Output) -> Result<()> {
        match *self {
            Self::Server => {
                out.word(0);
                Ok(())
            }
            Self::Client(time) => {
                out.word(1);
                time.encode(out)
            }
        }
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        match x.word()? {
            0 => Ok(Self::Server),
            1 => Ok(Self::Client(Time::decode(x)?)),
            _ => Err(BAD_XDR),
        }
    }
}

/// The attributes a change sets; `None` leaves one as it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetAttr {
    /// Permission bits.
    pub mode: Option<u32>,
    /// Owner.
    pub uid: Option<u32>,
    /// Group.
    pub gid: Option<u32>,
    /// Length of the data.
    pub size: Option<u64>,
    /// Last access.
    pub accessed: Option<SetTime>,
    /// Last change of data.
    pub modified: Option<SetTime>,
}

/// An optional unsigned int.
fn optional(x: &mut Input<'_>) -> Result<Option<u32>> {
    x.boolean()?.then(|| x.word()).transpose()
}

impl<'a> Xdr<'a> for SetAttr {
    fn encode(&self, out: &mut Output) -> Result<()> {
        for word in [self.mode, self.uid, self.gid] {
            out.word(u32::from(word.is_some()));
            if let Some(word) = word {
                out.word(word);
            }
        }
        self.size.encode(out)?;
        self.accessed.encode(out)?;
        self.modified.encode(out)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            mode: optional(x)?,
            uid: optional(x)?,
            gid: optional(x)?,
            size: Option::decode(x)?,
            accessed: Option::decode(x)?,
            modified: Option::decode(x)?,
        })
    }
}

/// What a program changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change<'a> {
    /// A new name for a new object.
    Create {
        /// The folder.
        parent: Object<'a>,
        /// The name.
        name: &'a [u8],
        /// What it names.
        new: New<'a>,
        /// Its permission bits.
        mode: u32,
    },
    /// Data written.
    Write {
        /// The file.
        file: Object<'a>,
        /// Where.
        offset: u64,
        /// The bytes, at most [`TRANSFER`].
        data: &'a [u8],
    },
    /// Attributes set.
    Setattr {
        /// The object.
        object: Object<'a>,
        /// What was set.
        set: SetAttr,
    },
    /// A name moved, over whatever had the new one.
    Rename {
        /// The folder that had it.
        from: Object<'a>,
        /// The name it had.
        old: &'a [u8],
        /// The folder that has it.
        to: Object<'a>,
        /// The name it has.
        new: &'a [u8],
    },
    /// Another name for an object.
    Link {
        /// The object.
        object: Object<'a>,
        /// The folder.
        parent: Object<'a>,
        /// The name.
        name: &'a [u8],
    },
    /// A name removed.
    Remove {
        /// The folder.
        parent: Object<'a>,
        /// The name.
        name: &'a [u8],
        /// It named a directory.
        directory: bool,
    },
}

impl<'a> Xdr<'a> for Change<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        match *self {
            Self::Create {
                parent,
                name,
                new,
                mode,
            } => {
                out.word(0);
                parent.encode(out)?;
                out.opaque(name)?;
                new.encode(out)?;
                out.word(mode);
            }
            Self::Write { file, offset, data } => {
                out.word(1);
                file.encode(out)?;
                out.quad(offset);
                out.opaque(data)?;
            }
            Self::Setattr { object, set } => {
                out.word(2);
                object.encode(out)?;
                set.encode(out)?;
            }
            Self::Rename { from, old, to, new } => {
                out.word(3);
                from.encode(out)?;
                out.opaque(old)?;
                to.encode(out)?;
                out.opaque(new)?;
            }
            Self::Link {
                object,
                parent,
                name,
            } => {
                out.word(4);
                object.encode(out)?;
                parent.encode(out)?;
                out.opaque(name)?;
            }
            Self::Remove {
                parent,
                name,
                directory,
            } => {
                out.word(5);
                parent.encode(out)?;
                out.opaque(name)?;
                out.word(u32::from(directory));
            }
        }
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        let name = |x: &mut Input<'a>| x.opaque(NAME_SIZE);
        Ok(match x.word()? {
            0 => Self::Create {
                parent: Object::decode(x)?,
                name: name(x)?,
                new: New::decode(x)?,
                mode: x.word()?,
            },
            1 => Self::Write {
                file: Object::decode(x)?,
                offset: x.quad()?,
                data: x.opaque(TRANSFER as usize)?,
            },
            2 => Self::Setattr {
                object: Object::decode(x)?,
                set: SetAttr::decode(x)?,
            },
            3 => Self::Rename {
                from: Object::decode(x)?,
                old: name(x)?,
                to: Object::decode(x)?,
                new: name(x)?,
            },
            4 => Self::Link {
                object: Object::decode(x)?,
                parent: Object::decode(x)?,
                name: name(x)?,
            },
            5 => Self::Remove {
                parent: Object::decode(x)?,
                name: name(x)?,
                directory: x.boolean()?,
            },
            _ => return Err(BAD_XDR),
        })
    }
}

/// A change and who made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The program's user.
    pub caller: Caller,
    /// What it did.
    pub change: Change<'a>,
}

impl<'a> Xdr<'a> for Entry<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.caller.encode(out)?;
        self.change.encode(out)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            caller: Caller::decode(x)?,
            change: Change::decode(x)?,
        })
    }
}
