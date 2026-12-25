//! What must outlive the process that talks to the server: the session, each
//! slot's sequence number and the request on it, and the opens and locks to
//! reclaim. The caller keeps them (in the sandbox, in the memory its
//! supervisor holds).
use crate::sync::lock;
use glidenfs_kernels::range::Range;
use std::{collections::BTreeMap, sync::Mutex};

use super::{Access, Limits, rpc::Cred};

/// A client ID (RFC 8881 §2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientId(pub u64);

/// A session ID (§2.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionId(pub [u8; 16]);

/// A stateid with a zero seqid, "the most current" (§8.2.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stateid(pub [u8; 16]);

/// The program's name for an owner of locks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LockOwner(pub u64);

/// The caller's name for one request of the program (FUSE's `unique`), the
/// same in every process of one mount and not used again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Unique(pub u64);

/// The session in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The client ID.
    pub client: ClientId,
    /// The session ID.
    pub id: SessionId,
    /// Slots granted.
    pub slots: u32,
    /// The opens are not all given to the server yet.
    pub reclaiming: bool,
    /// The server's lease and transfer sizes, once read.
    pub limits: Option<Limits>,
}

/// A request that must not run twice, as it was sent: a successor sends the
/// same bytes on the same slot, and the server answers from its reply cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The program's request it was made for.
    pub unique: Unique,
    /// Who made it.
    pub cred: Cred,
    /// COMPOUND4args, with SEQUENCE first.
    pub request: Vec<u8>,
}

/// [`Kept`], borrowed from the call that is about to send it.
#[derive(Clone, Copy, Debug)]
pub struct KeptRef<'a> {
    /// The program's request it was made for.
    pub unique: Unique,
    /// Who made it.
    pub cred: &'a Cred,
    /// COMPOUND4args, with SEQUENCE first.
    pub request: &'a [u8],
}

impl KeptRef<'_> {
    fn to_kept(self) -> Kept {
        Kept {
            unique: self.unique,
            cred: self.cred.clone(),
            request: self.request.to_vec(),
        }
    }
}

/// An open's name to the client and to the caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpenId(pub u64);

/// The locks of one owner under an open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locks {
    /// The program's name for the owner.
    pub owner: LockOwner,
    /// The server's stateid for them.
    pub stateid: Stateid,
    /// What is held.
    pub held: Vec<Range>,
}

/// Where an open stands at the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenState {
    /// OPEN was sent, or is about to be, and no reply was recorded.
    Pending,
    /// The server's stateid.
    Open(Stateid),
    /// The server revoked it or would not give it back: it is gone.
    Lost,
    /// Opened under a grant, without the server. Its owners of locks keep
    /// the holder's name for each in place of a stateid.
    Local {
        /// The node it is of.
        node: u64,
        /// The grant it was opened under, which a file left with no name is
        /// still covered by.
        grant: u64,
    },
}

/// One open file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// Its name here.
    pub id: OpenId,
    /// The program's request that opens it.
    pub unique: Unique,
    /// The filehandle, empty while pending.
    pub handle: Vec<u8>,
    /// Who opened it.
    pub cred: Cred,
    /// Share access.
    pub access: Access,
    /// Where it stands.
    pub state: OpenState,
    /// Its locks.
    pub locks: Vec<Locks>,
    /// The holder's count of losses when it was made: a later loss takes it.
    pub since: u64,
}

/// Why something could not be kept, so the call it was for is not made.
#[derive(Debug)]
pub enum Unkept {
    /// Every record of an open is taken.
    Opens,
    /// Every record of a locked range is taken.
    Locks,
    /// The record could not be written.
    Write(std::io::Error),
}

/// The caller's storage. A write must be visible to the next read, also one by
/// a successor of this process.
pub trait Store: Send + Sync {
    /// The session of an earlier process of this boot.
    fn session(&self) -> Option<Session>;
    /// Replace it. Under a new session ID every slot's sequence is 0; the
    /// requests kept stay.
    fn set_session(&self, session: Session) -> Result<(), Unkept>;
    /// The last sequence number used on `slot`.
    fn sequence(&self, slot: u32) -> u32;
    /// Record, before it is sent, the sequence number of the request on
    /// `slot` and, if it must not run twice, the request. Replaces both.
    fn set_slot(&self, slot: u32, sequence: u32, kept: Option<KeptRef<'_>>) -> Result<(), Unkept>;
    /// The slots that keep a request.
    fn kept(&self) -> Vec<(u32, Kept)>;
    /// Every open.
    fn opens(&self) -> Vec<Opened> {
        self.opens_if(&mut |_, _| true)
    }
    /// The opens `wanted` says of, told where each stands and the handle of its
    /// file: no other is copied. It must not call the store.
    fn opens_if(&self, wanted: &mut dyn FnMut(OpenState, &[u8]) -> bool) -> Vec<Opened>;
    /// Lend one open to `look`, which must not call the store. False if there
    /// is none.
    fn with_open(&self, id: OpenId, look: &mut dyn FnMut(&Opened)) -> bool;
    /// Add an open. False, and nothing changes, if its id is taken.
    fn add_open(&self, open: Opened) -> Result<bool, Unkept>;
    /// Change one open in one step: nothing else reads or changes it while
    /// `change` runs, which must not call the store. False if there is none.
    fn change_open(&self, id: OpenId, change: &mut dyn FnMut(&mut Opened)) -> Result<bool, Unkept>;
    /// Forget one.
    fn drop_open(&self, id: OpenId);
}

/// A [`Store`] that lasts as long as the process.
#[derive(Default)]
pub struct Memory(Mutex<State>);

#[derive(Default)]
struct State {
    session: Option<Session>,
    slots: BTreeMap<u32, (u32, Option<Kept>)>,
    opens: BTreeMap<OpenId, Opened>,
}

impl Memory {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut lock(&self.0))
    }
}

impl Store for Memory {
    fn session(&self) -> Option<Session> {
        self.with(|s| s.session)
    }
    fn set_session(&self, session: Session) -> Result<(), Unkept> {
        self.with(|s| {
            if s.session.is_none_or(|old| old.id != session.id) {
                s.slots.values_mut().for_each(|slot| slot.0 = 0);
            }
            s.session = Some(session);
        });
        Ok(())
    }
    fn sequence(&self, slot: u32) -> u32 {
        self.with(|s| s.slots.get(&slot).map_or(0, |slot| slot.0))
    }
    fn set_slot(&self, slot: u32, sequence: u32, kept: Option<KeptRef<'_>>) -> Result<(), Unkept> {
        let kept = kept.map(KeptRef::to_kept);
        self.with(|s| s.slots.insert(slot, (sequence, kept)));
        Ok(())
    }
    fn kept(&self) -> Vec<(u32, Kept)> {
        self.with(|s| {
            let kept = |(&slot, (_, kept)): (&u32, &(u32, Option<Kept>))| {
                kept.clone().map(|kept| (slot, kept))
            };
            s.slots.iter().filter_map(kept).collect()
        })
    }
    fn opens_if(&self, wanted: &mut dyn FnMut(OpenState, &[u8]) -> bool) -> Vec<Opened> {
        self.with(|s| {
            let opens = s.opens.values();
            let wanted = opens.filter(|open| wanted(open.state, &open.handle));
            wanted.cloned().collect()
        })
    }
    fn with_open(&self, id: OpenId, look: &mut dyn FnMut(&Opened)) -> bool {
        self.with(|s| s.opens.get(&id).map(look).is_some())
    }
    fn add_open(&self, open: Opened) -> Result<bool, Unkept> {
        Ok(self.with(|s| match s.opens.entry(open.id) {
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(open);
                true
            }
            std::collections::btree_map::Entry::Occupied(_) => false,
        }))
    }
    fn change_open(&self, id: OpenId, change: &mut dyn FnMut(&mut Opened)) -> Result<bool, Unkept> {
        Ok(self.with(|s| s.opens.get_mut(&id).map(change).is_some()))
    }
    fn drop_open(&self, id: OpenId) {
        self.with(|s| s.opens.remove(&id));
    }
}
