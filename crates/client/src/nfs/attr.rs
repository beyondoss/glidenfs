//! fattr4 (RFC 8881 §5): the attributes asked for, read into
//! [`wire::attr::Attr`](glidenfs_wire::attr::Attr), and those set.
use super::{Error, Result};
use glidenfs_wire::{
    attr::{Attr, FileType, Time},
    xdr::{Input, Output},
};

const TYPE: u32 = 1;
const CHANGE: u32 = 3;
const SIZE: u32 = 4;
const LEASE_TIME: u32 = 10;
const FILEID: u32 = 20;
const MAXREAD: u32 = 30;
const MAXWRITE: u32 = 31;
const MODE: u32 = 33;
const NUMLINKS: u32 = 35;
const OWNER: u32 = 36;
const OWNER_GROUP: u32 = 37;
const RAWDEV: u32 = 41;
const SPACE_USED: u32 = 45;
const TIME_ACCESS: u32 = 47;
const TIME_ACCESS_SET: u32 = 48;
const TIME_METADATA: u32 = 52;
const TIME_MODIFY: u32 = 53;
const TIME_MODIFY_SET: u32 = 54;

/// What GETATTR and READDIR are asked for, ascending, as the values come.
const WANTED: [u32; 13] = [
    TYPE,
    CHANGE,
    SIZE,
    FILEID,
    MODE,
    NUMLINKS,
    OWNER,
    OWNER_GROUP,
    RAWDEV,
    SPACE_USED,
    TIME_ACCESS,
    TIME_METADATA,
    TIME_MODIFY,
];

fn bitmap(out: &mut Output, bits: &[u32]) {
    let mut words = [0_u32; 3];
    for bit in bits {
        let word = usize::try_from(bit / 32).unwrap_or(usize::MAX);
        if let Some(word) = words.get_mut(word) {
            *word |= 1 << (bit % 32);
        }
    }
    out.word(3);
    out.words(&words);
}

/// The bitmap that asks for [`Attr`].
pub(super) fn wanted(out: &mut Output) {
    bitmap(out, &WANTED);
}

/// The bitmap that asks for the lease and the transfer sizes.
pub(super) fn wanted_limits(out: &mut Output) {
    bitmap(out, &[LEASE_TIME, MAXREAD, MAXWRITE]);
}

/// A bitmap4's first 96 bits.
pub(super) fn read_bitmap(x: &mut Input<'_>) -> Result<[u32; 3]> {
    let count = x.word()?;
    let mut words = [0; 3];
    for index in 0..count {
        let word = x.word()?;
        if let Some(slot) = words.get_mut(usize::try_from(index).unwrap_or(usize::MAX)) {
            *slot = word;
        }
    }
    Ok(words)
}

/// The values of a fattr4, after checking it has exactly `wanted`.
fn values<'a>(x: &mut Input<'a>, wanted: &[u32]) -> Result<Input<'a>> {
    let mut expected = Output::default();
    bitmap(&mut expected, wanted);
    let expected = read_bitmap(&mut Input(&expected.0))?;
    if read_bitmap(x)? != expected {
        return Err(Error::Protocol("other attributes than asked for"));
    }
    Ok(Input(x.opaque(4096)?))
}

fn time(x: &mut Input<'_>) -> Result<Time> {
    Ok(Time {
        seconds: x.quad()?,
        nanos: x.word()?,
    })
}

/// An owner string: this server sends the number.
fn id(x: &mut Input<'_>) -> Result<u32> {
    std::str::from_utf8(x.opaque(64)?)
        .ok()
        .and_then(|name| name.parse().ok())
        .ok_or(Error::Protocol("an owner that is not a number"))
}

/// A fattr4 asked for with [`wanted`].
pub(super) fn read(x: &mut Input<'_>) -> Result<Attr> {
    let mut x = values(x, &WANTED)?;
    let attr = Attr {
        kind: match x.word()? {
            1 => FileType::Regular,
            2 => FileType::Directory,
            3 => FileType::Block,
            4 => FileType::Character,
            5 => FileType::Symlink,
            6 => FileType::Socket,
            7 => FileType::Fifo,
            _ => return Err(Error::Protocol("an unknown file type")),
        },
        change: x.quad()?,
        size: x.quad()?,
        fileid: x.quad()?,
        mode: x.word()?,
        links: x.word()?,
        uid: id(&mut x)?,
        gid: id(&mut x)?,
        major: x.word()?,
        minor: x.word()?,
        used: x.quad()?,
        accessed: time(&mut x)?,
        changed: time(&mut x)?,
        modified: time(&mut x)?,
    };
    x.end()?;
    Ok(attr)
}

/// Lease seconds, most READ bytes, most WRITE bytes.
pub(super) fn read_limits(x: &mut Input<'_>) -> Result<(u32, u64, u64)> {
    let mut x = values(x, &[LEASE_TIME, MAXREAD, MAXWRITE])?;
    Ok((x.word()?, x.quad()?, x.quad()?))
}

/// The attributes to set; `None` leaves one as it is.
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
    /// Last access; `Some(None)` is the server's clock.
    pub accessed: Option<Option<Time>>,
    /// Last change of data.
    pub modified: Option<Option<Time>>,
}

fn set_time(out: &mut Output, to: Option<Time>) {
    match to {
        None => out.word(0),
        Some(time) => {
            out.word(1);
            out.quad(time.seconds);
            out.word(time.nanos);
        }
    }
}

impl SetAttr {
    /// Append the fattr4: values in the order of their numbers.
    pub(super) fn write(&self, out: &mut Output) -> Result<()> {
        let mut bits = Vec::new();
        let mut values = Output::default();
        if let Some(size) = self.size {
            bits.push(SIZE);
            values.quad(size);
        }
        if let Some(mode) = self.mode {
            bits.push(MODE);
            values.word(mode);
        }
        for (bit, id) in [(OWNER, self.uid), (OWNER_GROUP, self.gid)] {
            if let Some(id) = id {
                bits.push(bit);
                values.opaque(id.to_string().as_bytes())?;
            }
        }
        for (bit, time) in [
            (TIME_ACCESS_SET, self.accessed),
            (TIME_MODIFY_SET, self.modified),
        ] {
            if let Some(time) = time {
                bits.push(bit);
                set_time(&mut values, time);
            }
        }
        bitmap(out, &bits);
        out.opaque(&values.0)?;
        Ok(())
    }
}
