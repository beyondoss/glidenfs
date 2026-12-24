//! Locks of an open the server does not have: nobody else holds one that
//! conflicts while the file is lent, so they are decided among this mount's.
use super::{Asked, Mount, Owned, Reply, Step, route::Subject};
use crate::{
    fuse::{Lock, LockKind, reply},
    nfs::{self, LockOwner, OpenId, Range},
};
use glidenfs_kernels::{
    ownership::{
        LockId, NodeId,
        holder::{Answer, Call, Kind},
    },
    range::conflicts,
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

/// The holder's call that unlists lock `id`.
fn unlock(id: LockId) -> Call {
    Call {
        names: Vec::new(),
        links: 0,
        opened: None,
        kind: Kind::Unlock { id },
    }
}

impl Mount {
    /// Whether a lock of another owner of `node` cannot be had beside `asked`.
    fn in_the_way(&self, node: NodeId, open: OpenId, owner: LockOwner, asked: Range) -> bool {
        let others = self
            .client
            .locals()
            .into_iter()
            .filter(|o| o.node == node.0 && !self.client.lost(o.id));
        let mut held = others.flat_map(|o| {
            let id = o.id;
            o.locks.into_iter().map(move |locks| (id, locks))
        });
        held.any(|(id, locks)| {
            (id, locks.owner) != (open, owner)
                && locks.held.iter().any(|held| conflicts(*held, asked))
        })
    }

    /// Tell the holder that a lock it listed is gone.
    fn unlisted(&self, id: u64) -> Result<(), Step> {
        let mut state = self.owner.state();
        let seen = state.ends();
        match state.call(unlock(LockId(id)), None, self.owner.clock())? {
            Answer::Wait => Err(Step::Park { seen }),
            _ => Ok(()),
        }
    }

    /// Let go of all `owner` holds under `open`.
    pub(super) fn forget_locks(&self, open: &nfs::Local, owner: LockOwner) -> Result<(), Step> {
        let Some(locks) = open.locks.iter().find(|locks| locks.owner == owner) else {
            return Ok(());
        };
        self.unlisted(nfs::Local::held_as(locks))?;
        self.client.local_unlock(open.id, owner, ALL)?;
        Ok(())
    }

    /// Every `close`: the process's locks on the file go. The server's opens of
    /// it are the served handler's.
    pub(super) fn own_flush(&self, asked: &mut Asked<'_, '_>, owner: u64) -> Owned {
        let node = asked.node;
        for open in self.client.locals() {
            if open.node == node.0 {
                self.forget_locks(&open, LockOwner(owner))?;
            }
        }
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
        let taken = self.in_the_way(asked.node, OpenId(file), LockOwner(owner), range(lock));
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
        let Some(open) = self.client.local(id) else {
            return self.to_server_after_all(asked, Subject::Object(node));
        };
        let had = open.locks.iter().find(|locks| locks.owner == owner);
        if lock.kind == LockKind::Unlock {
            if let Some(locks) = had {
                let listed = nfs::Local::held_as(locks);
                self.client.local_unlock(id, owner, range(lock))?;
                let left = self.client.local(id);
                if !left.is_some_and(|o| o.locks.iter().any(|l| l.owner == owner)) {
                    self.unlisted(listed)?;
                }
            }
            return Ok(Some(Reply::Data(Vec::new())));
        }
        // Checked and recorded under one lock, so that two owners cannot both
        // find the range free.
        let mut state = self.owner.state();
        if self.in_the_way(node, id, owner, range(lock)) {
            return if wait {
                Err(Step::Again)
            } else {
                Ok(Some(Reply::Fail(Errno::AGAIN)))
            };
        }
        let listed = match had {
            Some(locks) => nfs::Local::held_as(locks),
            None => {
                let named = self.object_named(&state, node);
                let call = Call {
                    names: named.names,
                    links: named.links,
                    opened: named.opened,
                    kind: Kind::Lock {
                        id: LockId(asked.unique),
                    },
                };
                let seen = state.ends();
                match state.call(call, None, self.owner.clock())? {
                    Answer::Local => asked.unique,
                    Answer::Wait => return Err(Step::Park { seen }),
                    _ => {
                        drop(state);
                        return self.to_server_after_all(asked, Subject::Object(node));
                    }
                }
            }
        };
        if let Err(e) = self.client.local_lock(id, owner, range(lock), listed) {
            drop(state);
            if had.is_none() {
                self.unlisted(listed)?;
            }
            return Err(e.into());
        }
        Ok(Some(Reply::Data(Vec::new())))
    }

    /// Put right what a dead worker left: unlist every lock it listed and did
    /// not record, and count its opens again, which only memory held.
    pub(crate) fn reconcile(&self) -> std::io::Result<()> {
        for open in self.client.locals() {
            self.owner.state().tree.opened(NodeId(open.node))?;
        }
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
                .call(unlock(id), None, self.owner.clock())?;
        }
        Ok(())
    }
}
