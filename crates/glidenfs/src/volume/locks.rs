//! LOCK, LOCKT and LOCKU (RFC 8881 §§18.10 to 18.12): their arguments for
//! State, which decides them, and their replies.
use super::*;
use crate::status::{DENIED, ISDIR, SERVERFAULT, SYMLINK, WRONG_TYPE};
use shared::no_work;

impl Files<'_> {
    /// §18.10.3, §18.11.3, §18.12.3: only an ordinary file takes byte-range
    /// locks. The pseudo root is a directory.
    fn lockable(&self) -> Result<ObjectId> {
        match *self.handle()? {
            Handle::Pseudo => Err(ISDIR),
            Handle::Real(id) => match self.view(id)?.kind {
                ObjectKind::File => Ok(id),
                ObjectKind::Directory => Err(ISDIR),
                ObjectKind::Symlink => Err(SYMLINK),
                ObjectKind::Special => Err(WRONG_TYPE),
            },
        }
    }

    pub(super) fn unlock(
        &mut self,
        args: &args::UnlockArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let file = self.lockable()?;
        let stateid = self.stateid(args.stateid, false)?;
        budget.check(16)?;
        let op = Op::Unlock {
            file,
            stateid,
            offset: args.offset,
            length: args.length,
        };
        let Res::Stateid(next) = self.run(op, no_work)? else {
            return Err(SERVERFAULT);
        };
        self.answer(next, out);
        Ok(())
    }

    /// LOCK, or LOCKT when the owner is named rather than a stateid.
    pub(super) fn locks(
        &mut self,
        args: &args::LockArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let file = self.lockable()?;
        // READ_LT and READW_LT are odd (§18.10.1).
        let write = args.kind & 1 == 0;
        let (offset, length, reclaim) = (args.offset, args.length, args.reclaim);
        let lock = |locker| Op::Lock {
            file,
            locker,
            offset,
            length,
            write,
            reclaim,
            held: false,
        };
        let op = match args.owner {
            args::LockOwner::Named(owner) => Op::LockTest {
                file,
                owner: owner.to_vec(),
                offset,
                length,
                write,
            },
            args::LockOwner::New { open, name } => lock(Locker::New {
                open: self.stateid(open, false)?,
                owner: name.to_vec(),
            }),
            args::LockOwner::Existing(id) => lock(Locker::Existing(self.stateid(id, false)?)),
        };
        if matches!(op, Op::Lock { .. }) {
            budget.check(16)?;
        }
        match self.run(op, no_work)? {
            Res::Ok => Ok(()),
            Res::Stateid(next) => {
                self.answer(next, out);
                Ok(())
            }
            Res::Denied {
                client,
                owner,
                offset,
                length,
                write,
            } => {
                out.quad(offset);
                out.quad(length);
                out.word(if write { 2 } else { 1 });
                out.quad(client.0);
                out.opaque(&owner)?;
                Err(DENIED)
            }
            _ => Err(SERVERFAULT),
        }
    }
}
