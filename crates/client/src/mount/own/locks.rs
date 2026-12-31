//! Locks of an open the server does not have, decided among all this mount
//! holds of the file: nobody else's conflicts while the file is lent. What is
//! locked changes only when the holder's kernel says so, under the state's
//! lock, which the take back reads them under too.
use super::{Asked, Mount, Owned, Reply, Step, route::Subject};
use crate::mount::{
    files::{answered, range},
    rule::Forgotten,
    waits::Want,
};
use crate::{
    fuse::{Lock, LockKind, reply},
    nfs::{self, ALL, LockOwner, OpenId, Range},
    owner::State,
};
use glidenfs_kernels::{
    ownership::{
        CrossId, LockId, NodeId,
        holder::{Answer, Call, Kind, WriteBack},
    },
    range::{overlaps, subtract},
};

/// The server's handle of `node`'s file, empty if it has none.
fn handle_in(state: &State, node: NodeId) -> Vec<u8> {
    state.named(node).map_or_else(Vec::new, |h| h.0.to_vec())
}

/// The holder's call that unlists lock `id`, or with `keeps` lets part of it
/// go.
fn unlock(id: LockId, keeps: bool) -> Call {
    Call {
        // Letting go is never held at the server, so no number names it.
        id: CrossId(0),
        names: Vec::new(),
        links: 0,
        opened: None,
        kind: Kind::Unlock { id, keeps },
        write_back: WriteBack::Apart,
    }
}

impl Mount {
    /// Whether `owner` holds a write lock of `node` somewhere in `cut`.
    fn writes_under(&self, node: NodeId, owner: LockOwner, cut: Range) -> bool {
        let opens = self.client.locals_of(|of| of == node.0);
        let mut locks = opens.iter().flat_map(|open| open.locks.iter());
        locks.any(|locks| {
            let written = |held: &Range| held.write && overlaps(*held, cut);
            locks.owner == owner && locks.held.iter().any(written)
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
        let touched = |held: &Range| overlaps(*held, cut);
        if !locks.held.iter().any(touched) {
            return Ok(());
        }
        let keeps = locks
            .held
            .iter()
            .any(|held| subtract(*held, cut) != (None, None));
        let call = unlock(LockId(locks.name), keeps);
        let seen = state.ends();
        if self.owner.call(state, call, None, self.owner.clock())? == Answer::Wait {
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
        for open in self.client.locals_of(|of| of == node.0) {
            self.release_locks(&mut state, &open, owner, cut)?;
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
        if self.client.local(OpenId(file)).is_none() || self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(asked.node));
        }
        let closing = self.closing(asked);
        let handle = handle_in(&self.owner.state(), asked.node);
        let held = self.held_here(asked.node, &handle, LockOwner(owner), range(lock));
        if held.is_some() && closing {
            return Err(Step::Again);
        }
        let answer = answered(lock, held);
        Ok(Some(Reply::Data(reply::lock(answer).to_vec())))
    }

    pub(super) fn own_setlk(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        (owner, lock): (u64, Lock),
        flock: bool,
        wait: bool,
    ) -> Owned {
        let (node, id, owner) = (asked.node, OpenId(file), LockOwner(owner));
        // A lock under the server's open is the server's: the grant goes back,
        // and every other lock with it.
        if self.client.local(id).is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        // Whoever locks after may be another sandbox, which this file is given
        // back to: what was written to a mapping under a write lock that is
        // let go, or made weaker, goes into the log first.
        if lock.kind != LockKind::Write
            && self.note(asked.unique).forgotten.is_none()
            && self.writes_under(node, owner, range(lock))
        {
            return Err(Step::Pages {
                node,
                grown: None,
                then: Forgotten::Written,
                from: 0,
                drop_pages: false,
            });
        }
        if lock.kind == LockKind::Unlock {
            self.release_of(node, owner, range(lock))?;
            return Ok(Some(Reply::Data(Vec::new())));
        }
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        let closing = self.closing(asked);
        // Checked and recorded under one lock, so that two owners cannot both
        // find the range free, and nothing is added to what is being adopted.
        let mut state = self.owner.state();
        // Given to the server since it was looked at.
        let Some(open) = self.client.local(id) else {
            drop(state);
            return self.to_server_after_all(asked, Subject::Object(node));
        };
        let handle = handle_in(&state, node);
        if !self
            .in_the_way(node, &handle, owner, range(lock))
            .is_empty()
        {
            if closing {
                return Err(Step::Again);
            }
            let want = Want {
                owner,
                node,
                handle,
                range: range(lock),
            };
            return self.refused(asked, want, flock, wait).map(Some);
        }
        let had = open.locks.iter().find(|locks| locks.owner == owner);
        let listed = had.map_or(asked.unique, |locks| locks.name);
        let named = self.object_named(&state, node);
        let call = Call {
            id: CrossId(asked.unique),
            names: named.names,
            links: named.links,
            opened: named.opened,
            kind: Kind::Lock { id: LockId(listed) },
            write_back: WriteBack::Apart,
        };
        if !self.answered_here(&mut state, call)? {
            drop(state);
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        if let Err(e) = self.client.local_lock(id, owner, range(lock), listed) {
            if had.is_none() {
                let call = unlock(LockId(listed), false);
                self.owner
                    .call(&mut state, call, None, self.owner.clock())?;
            }
            return Err(e.into());
        }
        crate::sync::lock(&self.programs).locked(id.0, owner, lock.pid);
        // A process's locks on a file are one set: what another of its opens
        // held of these bytes is this lock now.
        let others = self.client.locals_of(|of| of == node.0);
        let cut = others
            .iter()
            .filter(|other| other.id != id)
            .try_for_each(|other| self.release_locks(&mut state, other, owner, range(lock)));
        self.client.lock_had(id, cut);
        Ok(Some(Reply::Data(Vec::new())))
    }

    /// Unlist every lock a dead worker listed and did not record.
    pub(crate) fn reconcile(&self) -> std::io::Result<()> {
        let recorded: std::collections::HashSet<u64> = self
            .client
            .locals()
            .iter()
            .flat_map(|open| open.locks.iter().map(|locks| locks.name))
            .collect();
        let listed: Vec<LockId> = self
            .owner
            .holder(|h| h.locks.iter().map(|l| l.id).collect());
        for id in listed.into_iter().filter(|id| !recorded.contains(&id.0)) {
            let mut state = self.owner.state();
            self.owner
                .call(&mut state, unlock(id, false), None, self.owner.clock())?;
        }
        Ok(())
    }
}
