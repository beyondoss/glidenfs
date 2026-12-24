//! LOCK, LOCKT and LOCKU (RFC 8881 §§18.10 to 18.12). Nothing here waits: a
//! lock held elsewhere is refused, and the caller asks again when it will.
//! What is held is kept by range, so that a restarted server can be told.
use super::{Client, Error, Locks, OpenId, Result, compound::Ops, decide::Class, open::stateid};
use glidenfs_kernels::{
    opcode::OpCode,
    range::{Range, subtract},
};
use glidenfs_wire::status::{BAD_STATE, DENIED, OK};

/// How LOCK names its owner.
#[derive(Clone, Copy)]
pub(super) enum Locker {
    /// The owner's first lock under an open: the open stateid, the client, the
    /// owner.
    New([u8; 16], u64, u64),
    /// Its lock stateid.
    Existing([u8; 16]),
}

/// The wire's offset and length of an inclusive range.
fn span(range: Range) -> (u64, u64) {
    let length = if range.hi == u64::MAX {
        u64::MAX
    } else {
        range.hi - range.lo + 1
    };
    (range.lo, length)
}

fn kind(range: Range) -> u32 {
    if range.write { 2 } else { 1 }
}

/// PUTFH, LOCK.
pub(super) fn lock_ops(handle: &[u8], range: Range, reclaim: bool, locker: Locker) -> Result<Ops> {
    let mut ops = Ops::on(handle, OpCode::Lock)?;
    let out = &mut ops.bytes;
    let (offset, length) = span(range);
    out.words(&[kind(range), u32::from(reclaim)]);
    out.quad(offset);
    out.quad(length);
    match locker {
        Locker::New(open, client, owner) => {
            // new_lock_owner, open_seqid, open stateid, lock_seqid, owner.
            out.words(&[1, 0]);
            out.0.extend_from_slice(&open);
            out.word(0);
            out.quad(client);
            out.opaque(&owner.to_be_bytes())?;
        }
        Locker::Existing(lock) => {
            out.word(0);
            out.0.extend_from_slice(&lock);
            out.word(0);
        }
    }
    Ok(ops)
}

/// `held` without the bytes of `cut`.
fn without(held: &[Range], cut: Range) -> Vec<Range> {
    held.iter()
        .flat_map(|range| {
            let (below, above) = subtract(*range, cut);
            below.into_iter().chain(above)
        })
        .collect()
}

impl Client {
    /// Lock `range` of an open file for `owner`, the program's name for itself.
    pub fn lock(&self, open: OpenId, owner: u64, range: Range) -> Result<()> {
        let held = self.opened(open)?;
        let answer = self.call(&held.cred, Class::Once, || {
            let now = self.opened(open)?;
            let locker = match now.locks.iter().find(|l| l.owner == owner) {
                Some(locks) => Locker::Existing(locks.stateid),
                None => Locker::New(now.stateid, self.session()?.client, owner),
            };
            lock_ops(&now.handle, range, false, locker)
        })?;
        let id = stateid(answer.results().on(OpCode::Lock)?)?;
        let mut now = self.opened(open)?;
        let at = match now.locks.iter().position(|l| l.owner == owner) {
            Some(at) => at,
            None => {
                now.locks.push(Locks {
                    owner,
                    stateid: id,
                    held: Vec::new(),
                });
                now.locks.len() - 1
            }
        };
        if let Some(locks) = now.locks.get_mut(at) {
            locks.stateid = id;
            // A lock over one's own replaces it (POSIX).
            locks.held = without(&locks.held, range);
            locks.held.push(range);
        }
        self.store.set_open(now);
        Ok(())
    }

    /// Whether `owner` could lock `range` now.
    pub fn test_lock(&self, open: OpenId, owner: u64, range: Range) -> Result<bool> {
        let held = self.opened(open)?;
        let answer = self.call(&held.cred, Class::Repeatable, || {
            let mut ops = Ops::on(&held.handle, OpCode::Lockt)?;
            let (offset, length) = span(range);
            let out = &mut ops.bytes;
            out.word(kind(range));
            out.quad(offset);
            out.quad(length);
            out.quad(self.session()?.client);
            out.opaque(&owner.to_be_bytes())?;
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.ok(OpCode::Putfh)?;
        match results.status(OpCode::Lockt)? {
            OK => Ok(true),
            DENIED => Ok(false),
            status => Err(Error::Status(status)),
        }
    }

    /// Release `range` of what `owner` holds under `open`.
    pub fn unlock(&self, open: OpenId, owner: u64, range: Range) -> Result<()> {
        let held = self.opened(open)?;
        if !held.locks.iter().any(|l| l.owner == owner) {
            return Ok(());
        }
        let answer = self.call(&held.cred, Class::Once, || {
            let now = self.opened(open)?;
            let locks = now.locks.iter().find(|l| l.owner == owner);
            let lock = locks.ok_or(Error::Status(BAD_STATE))?.stateid;
            let mut ops = Ops::on(&now.handle, OpCode::Locku)?;
            let (offset, length) = span(range);
            let out = &mut ops.bytes;
            out.words(&[kind(range), 0]);
            out.0.extend_from_slice(&lock);
            out.quad(offset);
            out.quad(length);
            Ok(ops)
        })?;
        let id = stateid(answer.results().on(OpCode::Locku)?)?;
        let mut now = self.opened(open)?;
        if let Some(locks) = now.locks.iter_mut().find(|l| l.owner == owner) {
            locks.stateid = id;
            locks.held = without(&locks.held, range);
        }
        self.store.set_open(now);
        Ok(())
    }

    /// Release every lock of every owner under `open`, as CLOSE needs.
    pub(super) fn unlock_all(&self, open: OpenId) -> Result<()> {
        let all = Range {
            lo: 0,
            hi: u64::MAX,
            write: false,
        };
        for locks in self.opened(open)?.locks {
            if !locks.held.is_empty() {
                self.unlock(open, locks.owner, all)?;
            }
        }
        Ok(())
    }
}
