//! Opens and locks answered without the server: kept in the same records as
//! the server's, so that an open keeps its name when the server takes it over.
use super::{
    Access, Client, Cred, Error, LockOwner, LockState, Locks, OpenId, OpenState, Opened, Range,
    Result, Stateid, Unique,
    establish::{Half, Whole},
};
use crate::sync::lock;
use glidenfs_kernels::{
    ownership::{GrantId, NodeId},
    range::subtract,
};

/// One open the server does not have.
#[derive(Clone, Debug)]
pub struct Local {
    /// Its name here.
    pub id: OpenId,
    /// The node it is of.
    pub node: NodeId,
    /// The grant it was opened under.
    pub grant: GrantId,
    /// Share access.
    pub access: Access,
    /// Who opened it.
    pub cred: Cred,
    /// Its locks, by owner.
    pub locks: Vec<HolderLocks>,
}

/// The locks of one owner under an open the server does not have.
#[derive(Clone, Debug)]
pub struct HolderLocks {
    /// The program's name for the owner.
    pub owner: LockOwner,
    /// The holder's name for them.
    pub name: u64,
    /// What is held.
    pub held: Vec<Range>,
}

/// An open the server has, with locks under it that it does not have.
pub(crate) struct Lent {
    /// Its name here and, to the server, its open-owner.
    pub(crate) id: OpenId,
    /// The holder's locks.
    pub(crate) locks: Vec<HolderLocks>,
}

/// The holder's among `locks`: the server has none of them.
fn holders(locks: Vec<Locks>) -> Vec<HolderLocks> {
    locks
        .into_iter()
        .filter_map(|locks| match locks.state {
            LockState::Holder(name) => Some(HolderLocks {
                owner: locks.owner,
                name,
                held: locks.held,
            }),
            LockState::Server(_) => None,
        })
        .collect()
}

/// The file an open is of, as far as its record says.
pub(crate) enum Of<'a> {
    /// The node, of an open the server does not have.
    Node(NodeId),
    /// The server's handle.
    Handle(&'a [u8]),
}

impl Opened {
    /// Whether it holds a lock the server does not have: one of an open
    /// answered here, or one not yet adopted of the server's.
    pub(super) fn holds_own_lock(&self) -> bool {
        self.locks
            .iter()
            .any(|locks| !locks.held.is_empty() && matches!(locks.state, LockState::Holder(_)))
    }
}

impl Local {
    fn of(open: Opened) -> Option<Self> {
        let OpenState::Local { node, grant } = open.state else {
            return None;
        };
        Some(Self {
            id: open.id,
            node,
            grant,
            access: open.access,
            cred: open.cred,
            // The server has no lock of an open it does not have.
            locks: holders(open.locks),
        })
    }
}

/// The session as the server has it.
#[derive(Clone, Copy, Debug)]
pub struct Made {
    session: super::store::SessionId,
    reclaimed: bool,
}

impl Made {
    pub(super) fn whole(session: Whole) -> Self {
        Self {
            session: session.id,
            reclaimed: true,
        }
    }

    /// One that the server has, and not yet all the opens and locks.
    pub(super) fn half(session: Half) -> Self {
        Self {
            session: session.id,
            reclaimed: false,
        }
    }

    /// Its id.
    pub fn id(&self) -> [u8; 16] {
        self.session.0
    }

    /// Whether every open and lock is given to it.
    pub fn reclaimed(&self) -> bool {
        self.reclaimed
    }
}

impl Client {
    /// Open `node` without the server. Asked again for the same request, the
    /// answer is the same open.
    pub fn local_open(
        &self,
        unique: Unique,
        cred: &Cred,
        access: Access,
        (node, grant): (NodeId, GrantId),
        handle: &[u8],
    ) -> Result<OpenId> {
        let id = self.pending_open(unique, cred, access)?;
        lock(&self.owners).unanswered_done(unique);
        self.store.change_open(id, &mut |open| {
            open.handle = handle.to_vec();
            open.state = OpenState::Local { node, grant };
        })?;
        Ok(id)
    }

    /// The open `id`, if the server does not have it.
    pub fn local(&self, id: OpenId) -> Option<Local> {
        let mut found = None;
        self.store
            .with_open(id, &mut |open| found = Local::of(open.clone()));
        found
    }

    /// Every open the server does not have.
    pub fn locals(&self) -> Vec<Local> {
        self.locals_of(|_| true)
    }

    /// Those of them on a node `wanted` says of: no other open is copied.
    pub fn locals_of(&self, wanted: impl Fn(u64) -> bool) -> Vec<Local> {
        let of = self.store.opens_if(
            &mut |state, _| matches!(state, OpenState::Local { node, .. } if wanted(node.0)),
        );
        of.into_iter().filter_map(Local::of).collect()
    }

    /// The handle of the open `id`, if the server has it and no loss took it:
    /// a lock of it may then be the holder's.
    pub(crate) fn usable_at_server(&self, id: OpenId) -> Option<Vec<u8>> {
        let mut found = None;
        self.store.with_open(id, &mut |open| {
            if matches!(open.state, OpenState::Open(_)) {
                found = Some(open.handle.clone());
            }
        });
        found.filter(|_| !self.lost(id))
    }

    /// Whether the server holds a lock under the open `id`.
    pub(crate) fn locked_at_server(&self, id: OpenId) -> bool {
        let mut locked = false;
        self.store.with_open(id, &mut |open| {
            let held = |l: &Locks| matches!(l.state, LockState::Server(_)) && !l.held.is_empty();
            locked = open.locks.iter().any(held);
        });
        locked
    }

    /// The holder's locks under the open `id`, whoever has the open.
    pub(crate) fn taken_under(&self, id: OpenId) -> Vec<HolderLocks> {
        let mut found = Vec::new();
        self.store
            .with_open(id, &mut |open| found = holders(open.locks.clone()));
        found
    }

    /// Every open the server has with locks it does not, of the file `handle`
    /// names; `None`, of any file.
    pub(crate) fn lent_opens(&self, handle: Option<&[u8]>) -> Vec<Lent> {
        let of = self.store.opens_if(&mut |state, theirs| {
            matches!(state, OpenState::Open(_) | OpenState::Reopen)
                && handle.is_none_or(|handle| theirs == handle)
        });
        of.into_iter()
            .filter(Opened::holds_own_lock)
            .map(|open| Lent {
                id: open.id,
                locks: holders(open.locks),
            })
            .collect()
    }

    /// Every lock this client holds on the file that is `node` to the opens
    /// answered here and `handle` to the server's.
    pub fn locks_of(&self, node: u64, handle: &[u8]) -> Vec<Locks> {
        let mut of = self.store.opens_if(&mut |state, theirs| match state {
            OpenState::Local { node: of, .. } => of.0 == node,
            OpenState::Open(_) | OpenState::Reopen => theirs == handle,
            OpenState::Pending | OpenState::Lost => false,
        });
        // What a loss took of the holder's blocks nobody.
        of.retain(|open| {
            let holders = matches!(open.state, OpenState::Local { .. }) || open.holds_own_lock();
            !holders || !self.lost(open.id)
        });
        of.into_iter().flat_map(|open| open.locks).collect()
    }

    /// Forget an open the server never had, with its locks.
    pub fn local_close(&self, id: OpenId) {
        self.store.drop_open(id);
    }

    /// `owner` holds `range` of `open` too, under the holder's name `lock`.
    pub fn local_lock(
        &self,
        open: OpenId,
        owner: LockOwner,
        range: Range,
        lock: u64,
    ) -> Result<()> {
        let done = self.store.change_open(open, &mut |now| {
            now.locked(owner, LockState::Holder(lock), range)
        })?;
        done.then_some(()).ok_or(Error::NotOpen)
    }

    /// `owner` no longer holds `range` of `open`. With nothing left the owner
    /// is forgotten.
    pub fn local_unlock(&self, open: OpenId, owner: LockOwner, range: Range) -> Result<()> {
        self.store.change_open(open, &mut |now| {
            for locks in now.locks.iter_mut().filter(|l| l.owner == owner) {
                locks.held = locks
                    .held
                    .iter()
                    .flat_map(|held| {
                        let (below, above) = subtract(*held, range);
                        below.into_iter().chain(above)
                    })
                    .collect();
            }
            now.locks.retain(|l| !l.held.is_empty());
        })?;
        Ok(())
    }

    /// The server made again what `old` named: every open of it names `new`.
    pub fn rehandle(&self, old: &[u8], new: &[u8]) -> Result<()> {
        for open in self.store.opens() {
            if open.handle == old {
                self.store
                    .change_open(open.id, &mut |now| now.handle = new.to_vec())?;
            }
        }
        Ok(())
    }

    /// The server now has `open` under `stateid`, on the file `handle`.
    pub fn adopted_open(&self, open: OpenId, stateid: [u8; 16], handle: &[u8]) -> Result<()> {
        self.store.change_open(open, &mut |now| {
            now.handle = handle.to_vec();
            now.state = OpenState::Open(Stateid(stateid));
        })?;
        Ok(())
    }

    /// The server's stateid for the locks of `owner` under `open`.
    pub fn adopted_lock(&self, open: OpenId, owner: LockOwner, stateid: [u8; 16]) -> Result<()> {
        self.store.change_open(open, &mut |now| {
            for locks in now.locks.iter_mut().filter(|l| l.owner == owner) {
                locks.state = LockState::Server(Stateid(stateid));
            }
        })?;
        Ok(())
    }

    /// The NFS session the server has, from the moment it has it. Never waits:
    /// what is still reclaimed under it may wait for whoever asks this.
    pub fn made(&self) -> Option<Made> {
        *lock(&self.made)
    }

    /// Have a session: another than `old`, which the server no longer knows,
    /// reclaiming what is held. A call of ours would do it too, but a holder
    /// that answers everything itself makes none.
    pub fn make_session(&self, old: Option<[u8; 16]>) -> super::Result<()> {
        match old {
            Some(old) => self.recover(super::store::SessionId(old)),
            None => self.go_on(),
        }
    }
}

/// The client's records, for a thread that must not wait for the server:
/// nothing here sends a call.
pub(crate) struct Books<'a>(&'a Client);

impl Client {
    /// Its records alone.
    pub(crate) fn books(&self) -> Books<'_> {
        Books(self)
    }
}

impl Books<'_> {
    pub(crate) fn made(&self) -> Option<Made> {
        self.0.made()
    }

    pub(crate) fn local(&self, id: OpenId) -> Option<Local> {
        self.0.local(id)
    }

    pub(crate) fn locals(&self) -> Vec<Local> {
        self.0.locals()
    }

    pub(crate) fn locals_of(&self, wanted: impl Fn(u64) -> bool) -> Vec<Local> {
        self.0.locals_of(wanted)
    }

    pub(crate) fn lent_opens(&self, handle: Option<&[u8]>) -> Vec<Lent> {
        self.0.lent_opens(handle)
    }

    pub(crate) fn lost(&self, id: OpenId) -> bool {
        self.0.lost(id)
    }

    pub(crate) fn lose_open(&self, id: OpenId) {
        self.0.lose_open(id);
    }

    pub(crate) fn adopted_open(
        &self,
        open: OpenId,
        stateid: [u8; 16],
        handle: &[u8],
    ) -> Result<()> {
        self.0.adopted_open(open, stateid, handle)
    }

    pub(crate) fn adopted_lock(
        &self,
        open: OpenId,
        owner: LockOwner,
        stateid: [u8; 16],
    ) -> Result<()> {
        self.0.adopted_lock(open, owner, stateid)
    }

    pub(crate) fn rehandle(&self, old: &[u8], new: &[u8]) -> Result<()> {
        self.0.rehandle(old, new)
    }

    /// It takes the session's lock, once it has stopped whoever makes one.
    pub(crate) fn copied(&self, owner: Vec<u8>) -> Result<()> {
        self.0.copied(owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whose a lock is does not depend on the bytes of a server's stateid.
    #[test]
    fn a_server_stateid_ending_in_zeros_is_the_servers() {
        let range = Range {
            lo: 0,
            hi: 9,
            write: true,
        };
        let mut open = Opened {
            id: OpenId(1),
            unique: Unique(1),
            handle: Vec::new(),
            cred: Cred::default(),
            access: Access::Both,
            state: OpenState::Open(Stateid([2; 16])),
            locks: Vec::new(),
            since: 0,
        };
        open.locked(LockOwner(9), LockState::Server(Stateid([0; 16])), range);
        assert!(!open.holds_own_lock());
        open.locked(LockOwner(8), LockState::Holder(7), range);
        assert!(open.holds_own_lock());
    }
}
