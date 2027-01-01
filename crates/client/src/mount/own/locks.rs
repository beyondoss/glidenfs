//! Locks taken here: of an open the server does not have, and of one it has
//! whose file is lent ([`lock_through`]). Each is decided among all this mount
//! holds of the file: nobody else's conflicts while the file is lent. What is
//! locked changes only when the holder's kernel says so, under the state's
//! lock, which the take back reads them under too.
use super::{Asked, Mount, Owned, Reply, Step, route::Subject};
use crate::fuse::On;
use crate::mount::{
    files::{answered, range},
    rule::Forgotten,
    waits::Want,
};
use crate::{
    fuse::{self, Lock, LockKind, reply},
    nfs::{ALL, HolderLocks, LockOwner, LockState, OpenId, Range},
    owner::State,
};
use glidenfs_kernels::{
    ownership::{
        CrossId, LockId, NodeId, Through,
        holder::{Answer, Call, Kind, WriteBack},
        lock_through,
    },
    range::{overlaps, subtract},
};
use std::time::{Duration, Instant};

/// How long after a folder is asked for a program's first lock waits for the
/// answer. One not answered by then holds no later lock either.
const ASKING: Duration = Duration::from_secs(1);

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
    /// Each open of `node` with locks taken here, and those locks.
    fn taken_of(&self, node: NodeId, handle: &[u8]) -> Vec<(OpenId, Vec<HolderLocks>)> {
        let local = self.client.locals_of(|of| of == node.0).into_iter();
        let mut all: Vec<_> = local.map(|open| (open.id, open.locks)).collect();
        if !handle.is_empty() {
            let lent = self.client.lent_opens(Some(handle)).into_iter();
            all.extend(lent.map(|open| (open.id, open.locks)));
        }
        all
    }

    /// Whether `owner` holds a write lock of `node` somewhere in `cut`.
    fn writes_under(&self, node: NodeId, owner: LockOwner, cut: Range) -> bool {
        let handle = handle_in(&self.owner.state(), node);
        let opens = self.taken_of(node, &handle);
        let mut locks = opens.iter().flat_map(|(_, locks)| locks);
        locks.any(|locks| {
            let written = |held: &Range| held.write && overlaps(*held, cut);
            locks.owner == owner && locks.held.iter().any(written)
        })
    }

    /// Let `owner` go of `cut` under the open `id`, which has `taken`.
    fn release_locks(
        &self,
        state: &mut State,
        (id, taken): (OpenId, &[HolderLocks]),
        owner: LockOwner,
        cut: Range,
    ) -> Result<(), Step> {
        let Some(locks) = taken.iter().find(|locks| locks.owner == owner) else {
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
            return Err(Step::Park {
                seen,
                on: On::LentFolder,
            });
        }
        self.client.local_unlock(id, owner, cut)?;
        Ok(())
    }

    /// Let go of all `owner` holds under the open `id`.
    pub(super) fn forget_locks(&self, id: OpenId, owner: LockOwner) -> Result<(), Step> {
        let mut state = self.owner.state();
        let taken = self.client.taken_under(id);
        self.release_locks(&mut state, (id, &taken), owner, ALL)
    }

    /// Let `owner` go of `cut` of `node`, through whichever open it was taken:
    /// a process's locks on a file are one set (POSIX).
    pub(super) fn release_of(
        &self,
        node: NodeId,
        owner: LockOwner,
        cut: Range,
    ) -> Result<(), Step> {
        let mut state = self.owner.state();
        let handle = handle_in(&state, node);
        for (id, taken) in self.taken_of(node, &handle) {
            self.release_locks(&mut state, (id, &taken), owner, cut)?;
        }
        Ok(())
    }

    /// Every `close`: the process's locks on the file go. The server's opens of
    /// it are the served handler's.
    pub(super) fn own_flush(&self, asked: &mut Asked<'_, '_>, owner: u64) -> Owned {
        self.release_of(asked.node, LockOwner(owner), ALL)?;
        Ok(None)
    }

    /// Whether the server holds a lock of `node`'s file for this mount: of
    /// `owner`, or `None`, of anybody.
    fn locked_there(&self, node: NodeId, owner: Option<LockOwner>) -> bool {
        let handle = handle_in(&self.owner.state(), node);
        self.client
            .locks_of(node.0, &handle)
            .iter()
            .filter(|locks| owner.is_none_or(|owner| locks.owner == owner))
            .any(|locks| matches!(locks.state, LockState::Server(_)) && !locks.held.is_empty())
    }

    /// A program's first lock of a file, through an open the server has, waits
    /// for its folder if that is being asked for: taken at the server it would
    /// keep every later lock from being taken here. It is asked for now if it
    /// is due. Nothing is held while waiting, neither a lock nor a request at
    /// the server, so nothing the grant waits for waits for this.
    pub(super) fn await_lending(
        &self,
        asked: &Asked<'_, '_>,
        call: &fuse::Call<'_>,
    ) -> Result<(), Step> {
        let fuse::Call::Setlk { handle, lock, .. } = *call else {
            return Ok(());
        };
        let Some(link) = crate::sync::lock(&self.link).clone() else {
            return Ok(());
        };
        let node = asked.node;
        if lock.kind == LockKind::Unlock
            || !crate::sync::lock(&self.opens).contains_key(&handle)
            || self.holding(node).is_some()
            || self.locked_there(node, None)
        {
            return Ok(());
        }
        let folder = self.owner.state().tree.parent(node);
        let Some(folder) = folder else { return Ok(()) };
        self.ask_for(folder);
        let lately = crate::sync::lock(&self.asked).lately(folder, ASKING, Instant::now());
        let handle = self.owner.state().named(folder);
        if lately && handle.is_some_and(|handle| link.asking(handle)) {
            return Err(Step::Again);
        }
        Ok(())
    }

    /// Where a lock call through the server's open `id` is answered. `None`:
    /// at the server as a call outside what is lent, the grant given back.
    fn through_server(
        &self,
        asked: &Asked<'_, '_>,
        id: OpenId,
        lets_go: bool,
    ) -> Result<Through, Step> {
        let node = asked.node;
        // As for a call that reads: the names and attributes are the server's
        // and ours, so the file is where the grant says.
        if self.current(asked)?.is_none() {
            return Ok(Through::GiveBack);
        }
        let handle = handle_in(&self.owner.state(), node);
        let of = self.client.usable_at_server(id);
        let served = crate::sync::lock(&self.opens).contains_key(&id.0);
        let usable = served && !handle.is_empty() && of.is_some_and(|of| of == handle);
        Ok(lock_through(usable, self.locked_there(node, None), lets_go))
    }

    /// Give the server a lock call that may not be answered here. The folder
    /// stays one to ask for if all that is in the way is a lock the server
    /// holds, which the program lets go.
    fn lock_at_server(&self, asked: &Asked<'_, '_>) -> Owned {
        let node = asked.node;
        if !self.locked_there(node, None) {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        self.rule_outside(asked.unique, |s| {
            self.subject_named(s, Subject::Object(node))
        })?;
        Ok(None)
    }

    /// The guest kernel drops the pages it has of a file the server had open
    /// before it was lent, once a grant, before a lock of it is taken here: as
    /// before every lock at the server, what others wrote is then read.
    fn read_again(&self, asked: &Asked<'_, '_>, id: OpenId) -> Result<(), Step> {
        let node = asked.node;
        let grant = self.holding(node);
        let mut opens = crate::sync::lock(&self.opens);
        let Some(served) = opens.get_mut(&id.0) else {
            return Ok(());
        };
        if served.dropped_under == grant {
            return Ok(());
        }
        if self.note(asked.unique).forgotten.is_none() {
            return Err(Step::Pages {
                node,
                grown: None,
                then: Forgotten::Written,
                range: (0, 0),
                drop_pages: true,
            });
        }
        served.dropped_under = grant;
        Ok(())
    }

    pub(super) fn own_getlk(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        owner: u64,
        lock: Lock,
    ) -> Owned {
        if self.client.local(OpenId(file)).is_none() {
            match self.through_server(asked, OpenId(file), false)? {
                Through::Here => {}
                Through::AtServer => return Ok(None),
                Through::GiveBack => return self.lock_at_server(asked),
            }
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
        // One under the server's open is taken here only where that open's file
        // is lent and the server holds no lock of it for us.
        let at_server = self.client.local(id).is_none();
        if at_server {
            let lets_go = lock.kind == LockKind::Unlock;
            match self.through_server(asked, id, lets_go)? {
                Through::Here => {}
                Through::AtServer => return Ok(None),
                Through::GiveBack => return self.lock_at_server(asked),
            }
            if !lets_go {
                self.read_again(asked, id)?;
            }
        } else if self.locked_there(node, Some(owner)) {
            // Its locks of a file are one set: what it let go of here the
            // server would keep.
            return self.lock_at_server(asked);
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
                range: (0, 0),
                drop_pages: false,
            });
        }
        if lock.kind == LockKind::Unlock {
            self.release_of(node, owner, range(lock))?;
            return Ok(Some(Reply::Data(Vec::new())));
        }
        let closing = self.closing(asked);
        // Checked and recorded under one lock, so that two owners cannot both
        // find the range free, and nothing is added to what is being adopted.
        let mut state = self.owner.state();
        // Given to the server, or lost, since it was looked at.
        let there = match at_server {
            true => self.client.usable_at_server(id).is_some(),
            false => self.client.local(id).is_some(),
        };
        if !there {
            drop(state);
            return self.to_server_after_all(asked, Subject::Object(node));
        }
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
        let taken = self.client.taken_under(id);
        let had = taken.iter().find(|locks| locks.owner == owner);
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
        let others = self.taken_of(node, &handle);
        let mut others = others.iter().filter(|(other, _)| *other != id);
        let cut = others.try_for_each(|(other, taken)| {
            self.release_locks(&mut state, (*other, taken), owner, range(lock))
        });
        self.client.lock_had(id, cut);
        Ok(Some(Reply::Data(Vec::new())))
    }

    /// Unlist every lock a dead worker listed and did not record.
    pub(crate) fn reconcile(&self) -> std::io::Result<()> {
        let local = self.client.locals().into_iter();
        let lent = self.client.lent_opens(None).into_iter();
        let recorded: std::collections::HashSet<u64> = local
            .flat_map(|open| open.locks)
            .chain(lent.flat_map(|open| open.locks))
            .map(|locks| locks.name)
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
