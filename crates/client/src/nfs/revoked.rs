//! State the server revoked (RFC 8881 §§8.5, 18.38, 18.48): SEQUENCE says
//! some was, TEST_STATEID finds which, FREE_STATEID acknowledges the loss.
use super::{
    Client, Cred, Error, LockState, OpenId, OpenState, Result, Stateid, compound::Ops, counted,
};
use crate::log;
use glidenfs_kernels::client_call::Class;
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{status::OK, xdr::Status};
use std::{fmt::Arguments, sync::atomic::Ordering};

impl Client {
    /// If SEQUENCE said state is revoked, find which opens lost theirs and
    /// mark them now, not when they are next used.
    pub(super) fn check_revoked(&self) {
        if !self.revoked.swap(false, Ordering::AcqRel) {
            return;
        }
        match self.test_stateids() {
            // The replies to the test itself still carried the flag.
            Ok(()) => self.revoked.store(false, Ordering::Release),
            // The call that was told stands; the next one looks again.
            Err(e) => {
                self.revoked.store(true, Ordering::Release);
                log(format_args!("testing for revoked state: {e}"));
            }
        }
    }

    fn test_stateids(&self) -> Result<()> {
        let mut held: Vec<(OpenId, Stateid)> = Vec::new();
        for open in self.store.opens() {
            if let OpenState::Open(stateid) = open.state {
                held.push((open.id, stateid));
                held.extend(open.locks.iter().filter_map(|l| match l.state {
                    LockState::Server(stateid) => Some((open.id, stateid)),
                    // The server does not have it, so cannot revoke it.
                    LockState::Holder(_) => None,
                }));
            }
        }
        if held.is_empty() {
            return Ok(());
        }
        let count = u32::try_from(held.len()).map_err(|_| Error::Protocol("too many stateids"))?;
        let session = self.session()?;
        let answer = self.on_new_session(session, &Cred::default(), Class::Repeatable, || {
            let mut ops = Ops::default();
            let out = ops.op(OpCode::TestStateid);
            out.word(count);
            for (_, stateid) in &held {
                out.0.extend_from_slice(&stateid.0);
            }
            Ok(ops)
        })?;
        let mut results = answer.results();
        let x = results.ok(OpCode::TestStateid)?;
        if x.word()? != count {
            return Err(Error::Protocol("TEST_STATEID answered another list"));
        }
        for &(open, stateid) in &held {
            let status = Status(x.word()?);
            if status != OK {
                self.mark_lost(open, format_args!("revoked: nfsstat4 {}", status.0));
                self.free_stateid(stateid)?;
            }
        }
        Ok(())
    }

    /// The open is gone; say so once.
    pub(super) fn mark_lost(&self, open: OpenId, why: Arguments<'_>) {
        let mut newly = false;
        let kept = self.store.change_open(open, &mut |open| {
            newly = open.state != OpenState::Lost;
            open.state = OpenState::Lost;
        });
        if let Err(e) = kept {
            log(format_args!(
                "open {} is lost, and that was not kept: {e:?}",
                open.0
            ));
        }
        if newly {
            log(format_args!(
                "lost_total={}: lost open {} or its lock: {why}",
                counted(&self.counts.lost),
                open.0
            ));
        }
    }

    fn free_stateid(&self, stateid: Stateid) -> Result<()> {
        let session = self.session()?;
        let answer = self.on_new_session(session, &Cred::default(), Class::Once, || {
            let mut ops = Ops::default();
            ops.op(OpCode::FreeStateid).0.extend_from_slice(&stateid.0);
            Ok(ops)
        })?;
        let status = answer.results().status(OpCode::FreeStateid)?;
        if status != OK {
            log(format_args!("FREE_STATEID: nfsstat4 {}", status.0));
        }
        Ok(())
    }
}
