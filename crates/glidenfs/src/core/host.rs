//! What [`State`] calls back while it decides: the records it has written, the
//! work a plan hands to the disk, the turns it gives to parked requests; and
//! the NFS number of each status it decides.

use super::{Core, Disk, Server};
use crate::{report::report, status, volume::data::Descriptor, xdr::Status};
use glidenfs_state::{self as state, Done, Host, Outcome, RequestId, State, Turn, Work};
use std::sync::Arc;

/// One call's [`state::Host`].
pub(super) struct Run<'a, 'd, 'e> {
    pub(super) core: &'a Core,
    pub(super) disk: Option<&'d mut Disk<'e>>,
}

impl Run<'_, '_, '_> {
    pub(super) fn work(&mut self, work: Work<Server>) -> Done<Server> {
        match work {
            Work::Confirm { .. } | Work::Record { .. } | Work::Expire { .. } => {
                let Some(records) = &self.core.records else {
                    return Done::Ok;
                };
                crate::seam::before_record();
                // A poisoned book may or may not match the disk.
                crate::sync::lock(records)
                    .map_or(Done::FlushFailed, |mut records| records.execute(work))
            }
            work => match self.disk.as_mut() {
                Some(disk) => disk(work),
                None => {
                    report(format_args!("a plan with no request to run it"));
                    Done::Err
                }
            },
        }
    }
}

impl Host<Server> for Run<'_, '_, '_> {
    fn locked(
        &mut self,
        call: impl FnOnce(&mut State<Server>, u64) -> Outcome<Server>,
    ) -> Outcome<Server> {
        let now = self.core.now();
        let Some(mut state) = self.core.lock() else {
            return Outcome::default();
        };
        let mut outcome = call(&mut state, now);
        for session in outcome.ended.drain(..) {
            self.core.backchannels.close(session);
        }
        drop(state);
        if let Some(table) = outcome.full.take() {
            self.core.refused_full(table);
        }
        outcome
    }

    fn execute(&mut self, work: Work<Server>) -> Done<Server> {
        self.work(work)
    }

    fn resume(&mut self, id: RequestId, turn: Turn<Server>) {
        let Ok(mut mail) = crate::sync::lock(&self.core.mail) else {
            return;
        };
        mail.insert(id, turn);
        drop(mail);
        self.core.arrived.notify_all();
    }

    fn close(&mut self, fd: Arc<Descriptor>) {
        drop(fd);
    }
}

/// The NFS number of a status State decided.
pub(crate) fn wire(status: state::Status) -> Status {
    use state::Status as S;
    match status {
        S::Ok => status::OK,
        S::NoEnt => status::NOENT,
        S::Exist => status::EXIST,
        S::ShareDenied => status::SHARE_DENIED,
        S::Denied => status::DENIED,
        S::Locked => status::LOCKED,
        S::LockRange => status::LOCK_RANGE,
        S::LocksHeld => status::LOCKS_HELD,
        S::OpenMode => status::OPENMODE,
        S::FileOpen => status::FILE_OPEN,
        S::Delay => status::DELAY,
        S::Io => status::IO,
        S::Perm => status::PERM,
        S::Inval => status::INVAL,
        S::NoSpace => status::NO_SPACE,
        S::Quota => status::DQUOT,
        S::ServerFault => status::SERVERFAULT,
        S::NoFileHandle => status::NO_FH,
        S::IsDir => status::ISDIR,
        S::NotDir => status::NOTDIR,
        S::Symlink => status::SYMLINK,
        S::WrongType => status::WRONG_TYPE,
        S::BadStateid => status::BAD_STATE,
        S::OldStateid => status::OLD_STATEID,
        S::Expired => status::EXPIRED,
        S::Grace => status::GRACE,
        S::NoGrace => status::NO_GRACE,
        S::ReclaimConflict => status::RECLAIM_CONFLICT,
        S::CompleteAlready => status::COMPLETE_ALREADY,
        S::StaleClientId => status::STALE_CLIENT,
        S::ClidInUse => status::CLID_INUSE,
        S::NotSame => status::NOT_SAME,
        S::WrongCred => status::WRONG_CRED,
        S::ClientIdBusy => status::CLIENTID_BUSY,
        S::BadSession => status::BAD_SESSION,
        S::BadSlot => status::BADSLOT,
        S::SeqMisordered => status::MISORDERED,
        S::SeqFalseRetry => status::FALSE_RETRY,
        S::RetryUncached => status::RETRY_UNCACHED_REP,
        S::NotOnlyOp => status::NOT_ONLY_OP,
        S::OpNotInSession => status::OP_NOT_IN_SESSION,
        S::ConnNotBound => status::CONN_NOT_BOUND_TO_SESSION,
        S::TooManyOps => status::TOO_MANY_OPS,
        S::ReqTooBig => status::REQ_TOO_BIG,
        S::RepTooBig => status::REP_TOO_BIG,
        S::RepTooBigToCache => status::REP_TOO_BIG_TO_CACHE,
        S::TooSmall => status::TOOSMALL,
    }
}
