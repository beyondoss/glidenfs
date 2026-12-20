//! The wire-level LOCK, LOCKT, LOCKU, CLOSE and TEST_STATEID helpers shared by
//! the locking tests (`lock_rfc`, `wirefx`).
#![allow(dead_code, clippy::indexing_slicing)]

use crate::wire::{Client, Dec, Enc, Res, StateId, fail, nfs};

pub(crate) const READ_LT: u32 = 1;
pub(crate) const WRITE_LT: u32 = 2;
pub(crate) const READW_LT: u32 = 3;
pub(crate) const WRITEW_LT: u32 = 4;
pub(crate) const DELAY: u32 = 10008;
pub(crate) const SERVERFAULT: u32 = 10006;
pub(crate) const LOCK_RANGE: u32 = 10028;
pub(crate) const LOCKS_HELD: u32 = 10037;
pub(crate) const STALE: u32 = 70;
pub(crate) const FREE_STATEID: u32 = 45;
pub(crate) const MAX: u64 = u64::MAX;

/// The outcome of a LOCK or LOCKT.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Out {
    Granted(StateId),
    /// LOCKT found no conflict.
    Free,
    Denied {
        lo: u64,
        len: u64,
    },
    Status(u32),
}

pub(crate) fn exec(c: &mut Client, fh: &[u8], op: u32, args: &Enc) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(fh).word(op).append(args);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    let put = d.op(nfs::PUTFH)?;
    if put != nfs::OK {
        return Ok((put, Vec::new()));
    }
    let status = d.op(op)?;
    Ok((status, d.0.to_vec()))
}

pub(crate) fn open_fh(c: &mut Client, fh: &[u8], owner: &[u8]) -> Res<StateId> {
    let mut a = Enc::default();
    a.words(&[0, 3, 0]).quad(c.clientid).opaque(owner);
    a.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let (status, body) = exec(c, fh, nfs::OPEN, &a)?;
    if status != nfs::OK {
        return fail(format!("OPEN status {status}"));
    }
    let mut d = Dec(&body);
    let id = d.stateid()?;
    Ok(id)
}

pub(crate) fn parse_lock(status: u32, body: &[u8]) -> Res<Out> {
    let mut d = Dec(body);
    match status {
        nfs::OK => Ok(Out::Granted(d.stateid()?)),
        nfs::DENIED => {
            let (lo, len) = (d.quad()?, d.quad()?);
            Ok(Out::Denied { lo, len })
        }
        other => Ok(Out::Status(other)),
    }
}

pub(crate) fn lock_new(
    c: &mut Client,
    fh: &[u8],
    open: StateId,
    span: (u32, u64, u64),
    owner: &[u8],
) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[span.0, 0]).quad(span.1).quad(span.2);
    a.word(1)
        .word(0)
        .stateid(open)
        .word(0)
        .quad(c.clientid)
        .opaque(owner);
    let (status, body) = exec(c, fh, nfs::LOCK, &a)?;
    parse_lock(status, &body)
}

pub(crate) fn lock_old(c: &mut Client, fh: &[u8], id: StateId, span: (u32, u64, u64)) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[span.0, 0]).quad(span.1).quad(span.2);
    a.word(0).stateid(id).word(0);
    let (status, body) = exec(c, fh, nfs::LOCK, &a)?;
    parse_lock(status, &body)
}

pub(crate) fn granted(out: Res<Out>) -> Res<StateId> {
    match out? {
        Out::Granted(id) => Ok(id),
        other => fail(format!("wanted a grant, got {other:?}")),
    }
}

pub(crate) fn locku(c: &mut Client, fh: &[u8], id: StateId, span: (u64, u64)) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[WRITE_LT, 0])
        .stateid(id)
        .quad(span.0)
        .quad(span.1);
    let (status, body) = exec(c, fh, nfs::LOCKU, &a)?;
    parse_lock(status, &body)
}

pub(crate) fn lockt(c: &mut Client, fh: &[u8], span: (u32, u64, u64)) -> Res<Out> {
    let mut a = Enc::default();
    a.word(span.0)
        .quad(span.1)
        .quad(span.2)
        .quad(c.clientid)
        .opaque(b"probe");
    let (status, body) = exec(c, fh, nfs::LOCKT, &a)?;
    if status == nfs::OK {
        return Ok(Out::Free);
    }
    parse_lock(status, &body)
}

/// Whether byte `byte` is unlocked as far as client `c` can tell.
pub(crate) fn free_byte(c: &mut Client, fh: &[u8], byte: u64) -> Res<bool> {
    match lockt(c, fh, (READ_LT, byte, 1))? {
        Out::Free => Ok(true),
        Out::Denied { .. } => Ok(false),
        other => fail(format!("LOCKT {byte}: {other:?}")),
    }
}

pub(crate) fn close(c: &mut Client, fh: &[u8], id: StateId) -> Res<u32> {
    let mut a = Enc::default();
    a.word(0).stateid(id);
    Ok(exec(c, fh, nfs::CLOSE, &a)?.0)
}

pub(crate) fn test_stateid(c: &mut Client, fh: &[u8], id: StateId) -> Res<u32> {
    let mut a = Enc::default();
    a.word(1).stateid(id);
    let (status, body) = exec(c, fh, nfs::TEST_STATEID, &a)?;
    if status != nfs::OK {
        return Ok(status);
    }
    let mut d = Dec(&body);
    d.word()?;
    d.word()
}

pub(crate) fn free_stateid(c: &mut Client, fh: &[u8], id: StateId) -> Res<u32> {
    let mut a = Enc::default();
    a.stateid(id);
    Ok(exec(c, fh, FREE_STATEID, &a)?.0)
}
