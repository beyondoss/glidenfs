//! What must outlive the process that talks to the server: the session, its
//! slots' sequence numbers, and the opens and locks to reclaim. The caller
//! keeps them (in the sandbox, in the memory its supervisor holds).
use glidenfs_kernels::range::Range;
use std::sync::{Mutex, PoisonError};

use super::rpc::Cred;

/// The session in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The client ID.
    pub client: u64,
    /// The session ID.
    pub id: [u8; 16],
    /// Slots granted.
    pub slots: u32,
    /// The opens are not all given to the server yet.
    pub reclaiming: bool,
}

/// An open's name to the client and to the caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpenId(pub u64);

/// The locks of one owner under an open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locks {
    /// The program's name for the owner.
    pub owner: u64,
    /// The server's stateid for them.
    pub stateid: [u8; 16],
    /// What is held.
    pub held: Vec<Range>,
}

/// One open file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// Its name here.
    pub id: OpenId,
    /// The filehandle.
    pub handle: Vec<u8>,
    /// Who opened it.
    pub cred: Cred,
    /// Share access: 1 read, 2 write, 3 both.
    pub access: u32,
    /// The server's stateid.
    pub stateid: [u8; 16],
    /// Its locks.
    pub locks: Vec<Locks>,
    /// The server could not give it back after a restart: it is gone.
    pub lost: bool,
}

/// The caller's storage. A write must be visible to the next read, also one by
/// a successor of this process.
pub trait Store: Send + Sync {
    /// The session of an earlier process of this boot.
    fn session(&self) -> Option<Session>;
    /// Replace it. Under a new session ID every slot's sequence is 0.
    fn set_session(&self, session: Session);
    /// The last sequence number used on `slot`.
    fn sequence(&self, slot: u32) -> u32;
    /// Record it before the request is sent.
    fn set_sequence(&self, slot: u32, sequence: u32);
    /// Every open.
    fn opens(&self) -> Vec<Opened>;
    /// One open.
    fn open(&self, id: OpenId) -> Option<Opened>;
    /// Add or replace one.
    fn set_open(&self, open: Opened);
    /// Forget one.
    fn drop_open(&self, id: OpenId);
}

/// A [`Store`] that lasts as long as the process.
#[derive(Default)]
pub struct Memory(Mutex<State>);

#[derive(Default)]
struct State {
    session: Option<Session>,
    sequences: std::collections::HashMap<u32, u32>,
    opens: std::collections::BTreeMap<OpenId, Opened>,
}

impl Memory {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        // Plain maps: what a panicking thread left is still whole.
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Store for Memory {
    fn session(&self) -> Option<Session> {
        self.with(|s| s.session)
    }
    fn set_session(&self, session: Session) {
        self.with(|s| {
            if s.session.is_none_or(|old| old.id != session.id) {
                s.sequences.clear();
            }
            s.session = Some(session);
        });
    }
    fn sequence(&self, slot: u32) -> u32 {
        self.with(|s| s.sequences.get(&slot).copied().unwrap_or(0))
    }
    fn set_sequence(&self, slot: u32, sequence: u32) {
        self.with(|s| s.sequences.insert(slot, sequence));
    }
    fn opens(&self) -> Vec<Opened> {
        self.with(|s| s.opens.values().cloned().collect())
    }
    fn open(&self, id: OpenId) -> Option<Opened> {
        self.with(|s| s.opens.get(&id).cloned())
    }
    fn set_open(&self, open: Opened) {
        self.with(|s| s.opens.insert(open.id, open));
    }
    fn drop_open(&self, id: OpenId) {
        self.with(|s| s.opens.remove(&id));
    }
}
