//! Locks of an open the server does not have, decided among all this mount
//! holds of the file: nobody else's conflicts while the file is lent. What is
//! locked changes only when the holder's kernel says so, under the state's
//! lock, which the take back reads them under too.
use super::{Asked, Mount, Owned, Reply, Step, route::Subject};
use crate::{
    fuse::{Lock, LockKind, reply},
    nfs::{self, LockOwner, OpenId, Range},
    owner::State,
};
use glidenfs_kernels::{
    ownership::{
        LockId, NodeId,
        holder::{Answer, Call, Kind},
    },
    range::{conflicts, subtract},
};
use rustix::io::Errno;

/// Every byte.
const ALL: Range = Range {
    lo: 0,
    hi: u64::MAX,
    write: false,
};

fn range(lock: Lock) -> Range {
    Range {
        lo: lock.start,
        hi: lock.end,
        write: lock.kind == LockKind::Write,
    }
}

/// The holder's call that unlists lock `id`, or with `keeps` lets part of it
/// go.
fn unlock(id: LockId, keeps: bool) -> Call {
    Call {
        names: Vec::new(),
        links: 0,
        opened: None,
        kind: Kind::Unlock { id, keeps },
    }
}

impl Mount {
    /// Whether another owner holds a lock of `node` that cannot be had beside
    /// `asked`: under an open answered here, or under one the server has, which
    /// this mount may also have locked through while the file is lent.
    fn in_the_way(&self, state: &State, node: NodeId, owner: LockOwner, asked: Range) -> bool {
        let handle = state.named(node);
        let handle = handle.as_ref().map_or(&[][..], |h| &h.0[..]);
        let mut others = self.client.locks_of(node.0, handle).into_iter();
        others.any(|locks| {
            locks.owner != owner && locks.held.iter().any(|held| conflicts(*held, asked))
        })
    }

    /// Let `owner` go of `cut` under `open`.
    fn release_locks(
        &self,
        state: &mut State,
        open: &nfs::Local,
        owner: LockOwner,
        cut: Range,
    ) -> Result<(), Step> {
        let Some(locks) = open.locks.iter().find(|locks| locks.owner == owner) else {
            return Ok(());
        };
        let keeps = locks
            .held
            .iter()
            .any(|held| subtract(*held, cut) != (None, None));
        let call = unlock(LockId(nfs::Local::held_as(locks)), keeps);
        let seen = state.ends();
        if state.call(call, None, self.owner.clock())? == Answer::Wait {
            return Err(Step::Park { seen });
        }
        self.client.local_unlock(open.id, owner, cut)?;
        Ok(())
    }

    /// Let go of all `owner` holds under the open `id`.
    pub(super) fn forget_locks(&self, id: OpenId, owner: LockOwner) -> Result<(), Step> {
        let mut state = self.owner.state();
        match self.client.local(id) {
            Some(open) => self.release_locks(&mut state, &open, owner, ALL),
            None => Ok(()),
        }
    }

    /// Let `owner` go of `cut` of `node`, through whichever open it was taken:
    /// a process's locks on a file are one set (POSIX).
    fn release_of(&self, node: NodeId, owner: LockOwner, cut: Range) -> Result<(), Step> {
        let mut state = self.owner.state();
        for open in self.client.locals() {
            if open.node == node.0 {
                self.release_locks(&mut state, &open, owner, cut)?;
            }
        }
        Ok(())
    }

    /// Every `close`: the process's locks on the file go. The server's opens of
    /// it are the served handler's.
    pub(super) fn own_flush(&self, asked: &mut Asked<'_, '_>, owner: u64) -> Owned {
        self.release_of(asked.node, LockOwner(owner), ALL)?;
        Ok(None)
    }

    pub(super) fn own_getlk(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        owner: u64,
        lock: Lock,
    ) -> Owned {
        if self.client.local(OpenId(file)).is_none() {
            return self.to_server_after_all(asked, Subject::Object(asked.node));
        }
        let state = self.owner.state();
        let taken = self.in_the_way(&state, asked.node, LockOwner(owner), range(lock));
        drop(state);
        let answer = if taken {
            Lock {
                start: 0,
                end: u64::MAX >> 1,
                kind: LockKind::Write,
                pid: 0,
            }
        } else {
            Lock {
                kind: LockKind::Unlock,
                ..lock
            }
        };
        Ok(Some(Reply::Data(reply::lock(answer).to_vec())))
    }

    pub(super) fn own_setlk(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        (owner, lock): (u64, Lock),
        wait: bool,
    ) -> Owned {
        let (node, id, owner) = (asked.node, OpenId(file), LockOwner(owner));
        // A lock under the server's open is the server's: the grant goes back,
        // and every other lock with it.
        if self.client.local(id).is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        if lock.kind == LockKind::Unlock {
            self.release_of(node, owner, range(lock))?;
            return Ok(Some(Reply::Data(Vec::new())));
        }
        // Checked and recorded under one lock, so that two owners cannot both
        // find the range free, and nothing is added to what is being adopted.
        let mut state = self.owner.state();
        // Given to the server since it was looked at.
        let Some(open) = self.client.local(id) else {
            drop(state);
            return self.to_server_after_all(asked, Subject::Object(node));
        };
        if self.in_the_way(&state, node, owner, range(lock)) {
            return if wait {
                Err(Step::Again)
            } else {
                Ok(Some(Reply::Fail(Errno::AGAIN)))
            };
        }
        let had = open.locks.iter().find(|locks| locks.owner == owner);
        let listed = had.map_or(asked.unique, nfs::Local::held_as);
        let named = self.object_named(&state, node);
        let call = Call {
            names: named.names,
            links: named.links,
            opened: named.opened,
            kind: Kind::Lock {
                id: LockId(listed),
            },
        };
        if !self.answered_here(&mut state, asked.unique, call)? {
            drop(state);
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        if let Err(e) = self.client.local_lock(id, owner, range(lock), listed) {
            if had.is_none() {
                state.call(unlock(LockId(listed), false), None, self.owner.clock())?;
            }
            return Err(e.into());
        }
        Ok(Some(Reply::Data(Vec::new())))
    }

    /// Unlist every lock a dead worker listed and did not record.
    pub(crate) fn reconcile(&self) -> std::io::Result<()> {
        let recorded: std::collections::HashSet<u64> = self
            .client
            .locals()
            .iter()
            .flat_map(|open| open.locks.iter().map(nfs::Local::held_as))
            .collect();
        let listed: Vec<LockId> = self
            .owner
            .holder(|h| h.locks.iter().map(|l| l.id).collect());
        for id in listed.into_iter().filter(|id| !recorded.contains(&id.0)) {
            self.owner
                .state()
                .call(unlock(id, false), None, self.owner.clock())?;
        }
        Ok(())
    }
}
