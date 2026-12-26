//! Opens and locks answered without the server: kept in the same records as
//! the server's, so that an open keeps its name when the server takes it over.
use super::{
    Access, Client, Cred, Error, LockOwner, Locks, OpenId, OpenState, Opened, Range, Result,
    Stateid, Unique,
};
use crate::sync::lock;
use glidenfs_kernels::range::subtract;

/// One open the server does not have.
#[derive(Clone, Debug)]
pub struct Local {
    /// Its name here.
    pub id: OpenId,
    /// The node it is of.
    pub node: u64,
    /// The grant it was opened under.
    pub grant: u64,
    /// Share access.
    pub access: Access,
    /// Who opened it.
    pub cred: Cred,
    /// Its locks, by owner; [`Local::held_as`] names each.
    pub locks: Vec<Locks>,
}

/// The holder's name for a lock in the place of a stateid.
fn named(lock: u64) -> Stateid {
    let mut bytes = [0; 16];
    if let Some(first) = bytes.first_chunk_mut::<8>() {
        *first = lock.to_be_bytes();
    }
    Stateid(bytes)
}

/// The file an open is of, as far as its record says.
pub(crate) enum Of<'a> {
    /// The node, of an open the server does not have.
    Node(u64),
    /// The server's handle.
    Handle(&'a [u8]),
}

impl Opened {
    /// Whether it holds a lock the server does not have: any of an open
    /// answered here, and one not yet adopted of the server's. Such a lock is
    /// under the holder's name, whose last eight bytes are zero; a stateid of
    /// the server's ends in a serial that never is.
    pub(super) fn holds_own_lock(&self) -> bool {
        let local = matches!(self.state, OpenState::Local { .. });
        self.locks
            .iter()
            .any(|locks| !locks.held.is_empty() && (local || locks.stateid.0.ends_with(&[0; 8])))
    }
}

impl Local {
    /// The holder's name for `locks`, of an open the server does not have.
    pub fn held_as(locks: &Locks) -> u64 {
        let first = locks.stateid.0.first_chunk().copied();
        first.map_or(0, u64::from_be_bytes)
    }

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
            locks: open.locks,
        })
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
        (node, grant): (u64, u64),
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
            &mut |state, _| matches!(state, OpenState::Local { node, .. } if wanted(node)),
        );
        of.into_iter().filter_map(Local::of).collect()
    }

    /// Every lock this client holds on the file that is `node` to the opens
    /// answered here and `handle` to the server's.
    pub fn locks_of(&self, node: u64, handle: &[u8]) -> Vec<Locks> {
        let mut of = self.store.opens_if(&mut |state, theirs| match state {
            OpenState::Local { node: of, .. } => of == node,
            OpenState::Open(_) | OpenState::Reopen => theirs == handle,
            OpenState::Pending | OpenState::Lost => false,
        });
        of.retain(|open| !matches!(open.state, OpenState::Local { .. }) || !self.lost(open.id));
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
        let done = self
            .store
            .change_open(open, &mut |now| now.locked(owner, named(lock), range))?;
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

    /// The server has opened what `open` is: under the stateid of `other`,
    /// which is forgotten.
    pub fn adopt_as(&self, open: OpenId, other: OpenId) -> Result<()> {
        let given = self.view(other, |now, stateid| (stateid, now.handle.clone()))?;
        self.store.drop_open(other);
        self.adopted_open(open, given.0.0, &given.1)
    }

    /// The server's stateid for the locks of `owner` under `open`.
    pub fn adopted_lock(&self, open: OpenId, owner: LockOwner, stateid: [u8; 16]) -> Result<()> {
        self.store.change_open(open, &mut |now| {
            for locks in now.locks.iter_mut().filter(|l| l.owner == owner) {
                locks.stateid = Stateid(stateid);
            }
        })?;
        Ok(())
    }

    /// The NFS session calls are made under, if there is one.
    pub fn session_id(&self) -> Option<[u8; 16]> {
        self.current().ok().map(|session| session.id.0)
    }

    /// The server no longer knows session `old`: make another, reclaiming what
    /// is held. A call of ours would learn it too, but a holder that answers
    /// everything itself makes none.
    pub fn session_gone(&self, old: [u8; 16]) -> super::Result<()> {
        self.recover(super::store::SessionId(old))
    }
}
