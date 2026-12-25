//! fattr4 (RFC 8881 §5): the attributes asked for, read into
//! [`wire::attr::Attr`](glidenfs_wire::attr::Attr), and those set.
use super::{Error, Result};
use glidenfs_wire::{
    attr::{Attr, FileType, Time},
    codec::Xdr,
    owner::{SetAttr, SetTime},
    xdr::{Input, Output},
};

const TYPE: u32 = 1;
const CHANGE: u32 = 3;
const SIZE: u32 = 4;
const RDATTR_ERROR: u32 = 11;
const FILEHANDLE: u32 = 19;
const LEASE_TIME: u32 = 10;
const FILEID: u32 = 20;
const MAXREAD: u32 = 30;
const MAXWRITE: u32 = 31;
const FILES_AVAIL: u32 = 21;
const FILES_FREE: u32 = 22;
const FILES_TOTAL: u32 = 23;
const SPACE_AVAIL: u32 = 42;
const SPACE_FREE: u32 = 43;
const SPACE_TOTAL: u32 = 44;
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

/// [`WANTED`] with the filehandle, and with why an entry has neither.
const FOUND: [u32; 15] = [
    TYPE,
    CHANGE,
    SIZE,
    RDATTR_ERROR,
    FILEHANDLE,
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

/// The bitmap READDIR asks with when it is to find the objects.
pub(super) fn wanted_found(out: &mut Output) {
    bitmap(out, &FOUND);
}

/// An entry's fattr4 asked for with [`wanted_found`]: the handle and the
/// attributes, or `None` when the server says only why it has neither.
pub(super) fn read_found(x: &mut Input<'_>) -> Result<Option<(Vec<u8>, Attr)>> {
    let given = read_bitmap(x)?;
    let mut x = Input(x.opaque(4096)?);
    let asked = |bits: &[u32]| {
        let mut out = Output::default();
        bitmap(&mut out, bits);
        read_bitmap(&mut Input(&out.0))
    };
    if given == asked(&[RDATTR_ERROR])? {
        return Ok(None);
    }
    if given != asked(&FOUND)? {
        return Err(Error::Protocol("other attributes than asked for"));
    }
    let (kind, change, size) = (FileType::decode(&mut x)?, x.quad()?, x.quad()?);
    if x.word()? != 0 {
        return Err(Error::Protocol("an entry both found and not"));
    }
    let handle = x.opaque(128)?.to_vec();
    Ok(Some((handle, rest(x, kind, change, size)?)))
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

/// What the file system holds, in bytes and in files.
const SPACE: [u32; 6] = [
    FILES_AVAIL,
    FILES_FREE,
    FILES_TOTAL,
    SPACE_AVAIL,
    SPACE_FREE,
    SPACE_TOTAL,
];

/// The file system's room: bytes and files.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    /// Bytes: all, free, and free to the caller.
    pub bytes: [u64; 3],
    /// Files: all, free, and free to the caller.
    pub files: [u64; 3],
}

/// The bitmap that asks for [`Usage`].
pub(super) fn wanted_space(out: &mut Output) {
    bitmap(out, &SPACE);
}

/// A fattr4 asked for with [`wanted_space`].
pub(super) fn read_space(x: &mut Input<'_>) -> Result<Usage> {
    let mut x = values(x, &SPACE)?;
    let [files_available, files_free, files] = [x.quad()?, x.quad()?, x.quad()?];
    let [available, free, bytes] = [x.quad()?, x.quad()?, x.quad()?];
    Ok(Usage {
        bytes: [bytes, free, available],
        files: [files, files_free, files_available],
    })
}

/// A fattr4 asked for with [`wanted`].
pub(super) fn read(x: &mut Input<'_>) -> Result<Attr> {
    let mut x = values(x, &WANTED)?;
    let (kind, change, size) = (FileType::decode(&mut x)?, x.quad()?, x.quad()?);
    rest(x, kind, change, size)
}

/// The values from the fileid on, which end a fattr4.
fn rest(mut x: Input<'_>, kind: FileType, change: u64, size: u64) -> Result<Attr> {
    let attr = Attr {
        kind,
        change,
        size,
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

fn set_time(out: &mut Output, to: SetTime) {
    match to {
        SetTime::Server {} => out.word(0),
        SetTime::Client { time } => {
            out.word(1);
            out.quad(time.seconds);
            out.word(time.nanos);
        }
    }
}

/// Append the fattr4 that sets `set`: values in the order of their numbers.
pub(super) fn write_set(out: &mut Output, set: &SetAttr) -> Result<()> {
    let mut bits = Vec::new();
    let mut values = Output::default();
    if let Some(size) = set.size {
        bits.push(SIZE);
        values.quad(size);
    }
    if let Some(mode) = set.mode {
        bits.push(MODE);
        values.word(mode);
    }
    for (bit, id) in [(OWNER, set.uid), (OWNER_GROUP, set.gid)] {
        if let Some(id) = id {
            bits.push(bit);
            values.opaque(id.to_string().as_bytes())?;
        }
    }
    for (bit, time) in [
        (TIME_ACCESS_SET, set.accessed),
        (TIME_MODIFY_SET, set.modified),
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
