//! LOCK, LOCKT and LOCKU (RFC 8881 §§18.10 to 18.12). Nothing here waits: a
//! lock held elsewhere is refused, and the caller asks again when it will.
//! What is held is kept by range, so that a restarted server can be told.
use super::{
    Client, ClientId, Error, LockOwner, LockState, Locks, OpenId, OpenState, Opened, Request,
    Result, Stateid,
    compound::Ops,
    counted,
    open::{Target, stateid},
};
use crate::log;
use glidenfs_kernels::{
    opcode::OpCode,
    range::{Range, overlaps, subtract},
};
use glidenfs_wire::{
    status::{BAD_STATE, DENIED, OK},
    xdr::Status,
};
use std::fmt;

/// Every byte.
pub const ALL: Range = Range {
    lo: 0,
    hi: u64::MAX,
    write: false,
};

/// How LOCK names its owner.
#[derive(Clone, Copy)]
pub(super) enum Locker {
    /// The owner's first lock under an open: the open stateid, the client, the
    /// owner.
    New(Stateid, ClientId, LockOwner),
    /// Its lock stateid.
    Existing(Stateid),
}

/// Whether a LOCKU refused with `status` had nothing left to do: its stateid
/// went with an open closed meanwhile, and nothing of the range is recorded
/// under it (`holds`), the open itself gone included. Any other failure to
/// look is that failure's: it does not say that nothing is held.
fn released_already(status: Status, holds: impl FnOnce() -> Result<bool>) -> Result<bool> {
    if status != BAD_STATE {
        return Ok(false);
    }
    match holds() {
        Ok(holds) => Ok(!holds),
        Err(Error::NotOpen) => Ok(true),
        Err(e) => Err(e),
    }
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
            out.0.extend_from_slice(&open.0);
            out.word(0);
            out.quad(client.0);
            out.opaque(&owner.0.to_be_bytes())?;
        }
        Locker::Existing(lock) => {
            out.word(0);
            out.0.extend_from_slice(&lock.0);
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

impl Opened {
    /// The server's stateid of `owner`'s locks, if it took any. A lock the
    /// server does not have yet has none: the call fails.
    fn lock_stateid(&self, owner: LockOwner) -> Result<Option<Stateid>> {
        let locks = self.locks.iter().find(|l| l.owner == owner);
        match locks.map(|l| l.state) {
            Some(LockState::Server(stateid)) => Ok(Some(stateid)),
            Some(LockState::Holder(_)) => {
                Err(Error::Protocol("a lock the server does not have yet"))
            }
            None => Ok(None),
        }
    }

    /// `owner` holds `range` too, as `state` says.
    pub(super) fn locked(&mut self, owner: LockOwner, state: LockState, range: Range) {
        let at = self.locks.iter().position(|l| l.owner == owner);
        let at = at.unwrap_or_else(|| {
            self.locks.push(Locks {
                owner,
                state,
                held: Vec::new(),
            });
            self.locks.len() - 1
        });
        if let Some(locks) = self.locks.get_mut(at) {
            locks.state = state;
            // A lock over one's own replaces it (POSIX).
            locks.held = without(&locks.held, range);
            locks.held.push(range);
        }
    }

    /// `owner` released `range`.
    fn unlocked(&mut self, owner: LockOwner, stateid: Stateid, range: Range) {
        if let Some(locks) = self.locks.iter_mut().find(|l| l.owner == owner) {
            locks.state = LockState::Server(stateid);
            locks.held = without(&locks.held, range);
        }
    }

    /// Whether `owner` is recorded to hold a byte of `range`.
    fn holds(&self, owner: LockOwner, range: Range) -> bool {
        let mine = self.locks.iter().filter(|locks| locks.owner == owner);
        let mut held = mine.flat_map(|locks| locks.held.iter());
        held.any(|held| overlaps(*held, range))
    }
}

impl Client {
    /// A lock another owner holds that keeps `owner` from locking `range` of an
    /// open file now, if the server has one.
    pub fn test_lock(&self, open: OpenId, owner: LockOwner, range: Range) -> Result<Option<Range>> {
        let held = self.target(open)?;
        let answer = self.call(&held.cred, || {
            let mut ops = Ops::on(&held.handle, OpCode::Lockt)?;
            let (offset, length) = span(range);
            let out = &mut ops.bytes;
            out.word(kind(range));
            out.quad(offset);
            out.quad(length);
            out.quad(self.session()?.client.0);
            out.opaque(&owner.0.to_be_bytes())?;
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.ok(OpCode::Putfh)?;
        match results.status(OpCode::Lockt)? {
            OK => Ok(None),
            DENIED => {
                // LOCK4denied (§18.10.2): offset, length, locktype, owner.
                let offset = results.x.quad()?;
                let length = results.x.quad()?;
                let write = results.x.word()?
                    != kind(Range {
                        write: false,
                        ..range
                    });
                let held = glidenfs_kernels::range::range(offset, length, write);
                held.map(Some)
                    .ok_or(Error::Protocol("a lock of no bytes is in the way"))
            }
            status => Err(Error::Status {
                op: OpCode::Lockt,
                status,
            }),
        }
    }
}

fn locku_ops(handle: &[u8], lock: Stateid, range: Range) -> Result<Ops> {
    let mut ops = Ops::on(handle, OpCode::Locku)?;
    let (offset, length) = span(range);
    let out = &mut ops.bytes;
    out.words(&[kind(range), 0]);
    out.0.extend_from_slice(&lock.0);
    out.quad(offset);
    out.quad(length);
    Ok(ops)
}

impl Client {
    /// What became of cutting `open`'s newly recorded lock from the other
    /// opens' records of its owner. Once recorded, the program has the lock,
    /// whoever keeps it: what another open still says of it is a record too
    /// many, the safe side, and the next unlock cuts it again. So a cut that
    /// failed, or has to wait, is counted and said, not the lock's failure.
    pub(crate) fn lock_had(&self, open: OpenId, cut: std::result::Result<(), impl fmt::Debug>) {
        if let Err(e) = cut {
            log(format_args!(
                "uncut_total={}: open {}: locked, another open's record of it not cut: {e:?}",
                counted(&self.counts.uncut),
                open.0
            ));
        }
    }

    /// An owner's locks of a file are one set, under whichever open each was
    /// taken: what it locked or released through `open` is no longer what its
    /// other opens of the file say they hold.
    fn elsewhere_cut(
        &self,
        open: OpenId,
        handle: &[u8],
        owner: LockOwner,
        range: Range,
    ) -> Result<()> {
        let others = self.store.opens_if(&mut |state, theirs| {
            matches!(state, OpenState::Open(_) | OpenState::Reopen) && theirs == handle
        });
        let stale = others
            .into_iter()
            .filter(|other| other.id != open && other.holds(owner, range));
        for other in stale {
            self.store.change_open(other.id, &mut |now| {
                for locks in now.locks.iter_mut().filter(|l| l.owner == owner) {
                    locks.held = without(&locks.held, range);
                }
            })?;
        }
        Ok(())
    }

    /// LOCKU of a range that was given and could not be written down.
    fn return_lock(&self, held: &Target, lock: Stateid, range: Range) -> Result<()> {
        let answer = self.call(&held.cred, || locku_ops(&held.handle, lock, range))?;
        answer.results().on(OpCode::Locku)?;
        Ok(())
    }
}

impl Request<'_> {
    /// Lock `range` of an open file for `owner`, the program's name for itself.
    pub fn lock(&mut self, open: OpenId, owner: LockOwner, range: Range) -> Result<()> {
        let client = self.client;
        let held = client.target(open)?;
        let answer = self
            .once(&held.cred, || {
                let (stateid, existing) =
                    client.view(open, |now, stateid| (stateid, now.lock_stateid(owner)))?;
                let locker = match existing? {
                    Some(lock) => Locker::Existing(lock),
                    None => Locker::New(stateid, client.session()?.client, owner),
                };
                lock_ops(&held.handle, range, false, locker)
            })?
            .without_attributes();
        let id = stateid(answer.results().on(OpCode::Lock)?)?;
        let recorded = client.store.change_open(open, &mut |now| {
            now.locked(owner, LockState::Server(id), range)
        });
        match recorded {
            // Closed while the lock was on its way.
            Ok(true) => {
                let cut = client.elsewhere_cut(open, &held.handle, owner, range);
                client.lock_had(open, cut);
                Ok(())
            }
            Ok(false) => Err(Error::NotOpen),
            // A lock that cannot be written down could not be reclaimed: it
            // is given back before the program hears.
            Err(full) => {
                self.client.return_lock(&held, id, range)?;
                Err(full.into())
            }
        }
    }

    /// Release `range` of what `owner` holds under `open`.
    pub fn unlock(&mut self, open: OpenId, owner: LockOwner, range: Range) -> Result<()> {
        // A loss fails the program's call; CLOSE still lets the lock go.
        if self.client.lost(open) {
            return Err(Error::Lost);
        }
        self.unlock_any(open, owner, range)
    }

    /// [`Request::unlock`], also under an open a loss took.
    fn unlock_any(&mut self, open: OpenId, owner: LockOwner, range: Range) -> Result<()> {
        let client = self.client;
        // It holds nothing, and the server has nothing of it.
        client.session()?;
        if client.unopened(open) {
            return Ok(());
        }
        if client
            .view_any(open, |now, _| now.lock_stateid(owner))??
            .is_none()
        {
            return Ok(());
        }
        let held = client.target_any(open)?;
        let answer = self
            .once(&held.cred, || {
                let lock = client.view_any(open, |now, _| now.lock_stateid(owner))??;
                let lock = lock.ok_or(Error::NotOpen)?;
                locku_ops(&held.handle, lock, range)
            })?
            .without_attributes();
        let answered = answer.results().on(OpCode::Locku).and_then(stateid);
        let id = match answered {
            Ok(id) => id,
            // The open was closed while this was on its way, by a thread of
            // the same owner, and its stateid went with it. What this was to
            // release was released first: nothing of the range is recorded
            // under it. Linux's `close` does not fail here either.
            Err(Error::Status { op, status }) => {
                let holds = || client.view_any(open, |now, _| now.holds(owner, range));
                if released_already(status, holds)? {
                    return Ok(());
                }
                return Err(Error::Status { op, status });
            }
            Err(e) => return Err(e),
        };
        // The others first, this open's record last: until it is written this
        // open still says it holds the range, so a successor that makes the
        // request again cuts them all, also for a CLOSE, which unlocks only
        // what its open says is held.
        let others = client.elsewhere_cut(open, &held.handle, owner, range);
        client
            .store
            .change_open(open, &mut |now| now.unlocked(owner, id, range))?;
        others
    }

    /// Release every lock of every owner under `open`, as CLOSE needs.
    pub(super) fn unlock_all(&mut self, open: OpenId) -> Result<()> {
        let owners: Vec<LockOwner> = self.client.view_any(open, |now, _| {
            let holding = now.locks.iter().filter(|locks| !locks.held.is_empty());
            holding.map(|locks| locks.owner).collect()
        })?;
        for owner in owners {
            self.unlock_any(open, owner, ALL)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unit: no run makes the store lose an open between a LOCKU's refusal
    /// and the look at what it held.
    #[test]
    fn an_unlock_of_a_closed_opens_stateid_fails_only_with_something_held() {
        let released = |status, holds| released_already(status, || holds);
        assert!(matches!(released(BAD_STATE, Ok(false)), Ok(true)));
        assert!(matches!(released(BAD_STATE, Err(Error::NotOpen)), Ok(true)));
        assert!(matches!(released(BAD_STATE, Ok(true)), Ok(false)));
        assert!(matches!(released(DENIED, Ok(false)), Ok(false)));
        let lost = released(BAD_STATE, Err(Error::Lost));
        assert!(matches!(lost, Err(Error::Lost)), "{lost:?}");
    }
}
