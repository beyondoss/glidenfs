//! Wire helpers the mk-state tests share.
use crate::wire::{Client, Dec, Enc, Res, nfs};

pub(crate) fn lookup_fh(c: &mut Client, name: &[u8]) -> Res<Vec<u8>> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&c.dir)
        .word(nfs::LOOKUP)
        .opaque(name)
        .word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::LOOKUP)?;
    d.ok(nfs::GETFH)?;
    Ok(d.opaque(128)?.to_vec())
}

pub(crate) fn mkdir(c: &mut Client, name: &[u8]) -> Res<Vec<u8>> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&c.dir)
        .word(nfs::CREATE)
        .words(&[2])
        .opaque(name)
        .words(&[2, 0, 2, 4, 0o755])
        .word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::CREATE)?;
    d.take(20)?;
    d.bitmap()?;
    d.ok(nfs::GETFH)?;
    Ok(d.opaque(128)?.to_vec())
}

/// The attributes of an object that the mk-state tests look at.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Attrs {
    pub(crate) kind: Option<u32>,
    pub(crate) size: Option<u64>,
    pub(crate) change: Option<u64>,
    pub(crate) mode: Option<u32>,
    pub(crate) nlink: Option<u32>,
    pub(crate) owner: Option<Vec<u8>>,
    pub(crate) group: Option<Vec<u8>>,
    pub(crate) atime: Option<(i64, u32)>,
    pub(crate) mtime: Option<(i64, u32)>,
}

pub(crate) const TYPE: u32 = 1;
pub(crate) const CHANGE: u32 = 3;
pub(crate) const SIZE: u32 = 4;
pub(crate) const MODE: u32 = 33;
pub(crate) const NUMLINKS: u32 = 35;
pub(crate) const OWNER: u32 = 36;
pub(crate) const OWNER_GROUP: u32 = 37;
pub(crate) const TIME_ACCESS: u32 = 47;
pub(crate) const TIME_MODIFY: u32 = 53;

pub(crate) const NF4REG: u32 = 1;
pub(crate) const NF4DIR: u32 = 2;
pub(crate) const NF4LNK: u32 = 5;
pub(crate) const NF4SOCK: u32 = 6;
pub(crate) const NF4FIFO: u32 = 7;

/// A bitmap word pair with the listed attribute numbers set.
pub(crate) fn bits(list: &[u32]) -> [u32; 2] {
    let mut words = [0; 2];
    for bit in list {
        words[(bit / 32) as usize] |= 1 << (bit % 32);
    }
    words
}

fn nfstime(d: &mut Dec<'_>) -> Res<(i64, u32)> {
    Ok((i64::from_be_bytes(d.fixed()?), d.word()?))
}

/// GETATTR of `list` on `fh` (RFC 8881 §18.7).
pub(crate) fn getattr(c: &mut Client, fh: &[u8], list: &[u32]) -> Res<Attrs> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(fh)
        .word(nfs::GETATTR)
        .word(2)
        .words(&bits(list));
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::GETATTR)?;
    let got = d.bitmap()?;
    let mut d = Dec(d.opaque(4096)?);
    let has = |bit: u32| {
        got.get((bit / 32) as usize)
            .is_some_and(|w| w >> (bit % 32) & 1 == 1)
    };
    let mut a = Attrs::default();
    for bit in list {
        if !has(*bit) {
            continue;
        }
        match *bit {
            TYPE => a.kind = Some(d.word()?),
            CHANGE => a.change = Some(d.quad()?),
            SIZE => a.size = Some(d.quad()?),
            MODE => a.mode = Some(d.word()?),
            NUMLINKS => a.nlink = Some(d.word()?),
            OWNER => a.owner = Some(d.opaque(64)?.to_vec()),
            OWNER_GROUP => a.group = Some(d.opaque(64)?.to_vec()),
            TIME_ACCESS => a.atime = Some(nfstime(&mut d)?),
            TIME_MODIFY => a.mtime = Some(nfstime(&mut d)?),
            other => return crate::wire::fail(format!("getattr cannot decode {other}")),
        }
    }
    Ok(a)
}

/// CREATE (RFC 8881 §18.4) of `kind` named `name` in `dir`, with mode `mode`.
/// The status, and the new handle when it succeeded.
pub(crate) fn create(
    c: &mut Client,
    dir: &[u8],
    kind: u32,
    name: &[u8],
    mode: u32,
) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(dir)
        .word(nfs::CREATE)
        .word(kind);
    if kind == NF4LNK {
        ops.opaque(b"target");
    }
    ops.opaque(name).words(&[2, 0, 2, 4, mode]).word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::CREATE)?;
    if status != nfs::OK {
        return Ok((status, Vec::new()));
    }
    d.take(20)?;
    d.bitmap()?;
    d.ok(nfs::GETFH)?;
    Ok((status, d.opaque(128)?.to_vec()))
}

/// SETATTR (RFC 8881 §18.30) with the anonymous stateid: the status and the
/// bitmap of attributes it reports as set.
pub(crate) fn setattr(
    c: &mut Client,
    fh: &[u8],
    list: &[u32],
    values: &Enc,
) -> Res<(u32, Vec<u32>)> {
    use crate::wire::StateId;
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(fh)
        .word(nfs::SETATTR)
        .stateid(StateId {
            seq: 0,
            other: [0; 12],
        })
        .word(2)
        .words(&bits(list))
        .opaque(&values.0);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::SETATTR)?;
    Ok((status, d.bitmap()?))
}
