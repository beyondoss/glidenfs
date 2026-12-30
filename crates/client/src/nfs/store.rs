//! What must outlive the process that talks to the server: the session, each
//! slot's sequence number and the request on it, and the opens and locks to
//! reclaim. The caller keeps them (in the sandbox, in the memory its
//! supervisor holds).
use super::{Access, Limits, rpc::Cred};
use glidenfs_kernels::{
    ownership::{GrantId, NodeId},
    range::Range,
};

/// A client ID (RFC 8881 §2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientId(pub u64);

/// A session ID (§2.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionId(pub [u8; 16]);

/// A stateid with a zero seqid, "the most current" (§8.2.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Stateid(pub [u8; 16]);

/// The program's name for an owner of locks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LockOwner(pub u64);

/// The caller's name for one request of the program (FUSE's `unique`), the
/// same in every process of one mount and not used again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Unique(pub u64);

/// How far giving the opens to a server that does not know them has come. It
/// refuses to be given any after RECLAIM_COMPLETE, so that all were given is
/// written down before that is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reclaim {
    /// Nothing is left to do.
    Done,
    /// Some are not given yet.
    Opens,
    /// All are given: RECLAIM_COMPLETE is left to say, or was said unheard.
    Complete,
}

/// The session in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The client ID.
    pub client: ClientId,
    /// The session ID.
    pub id: SessionId,
    /// Slots granted.
    pub slots: u32,
    /// What the server has yet to be given of the opens.
    pub reclaim: Reclaim,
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
    /// A copy to keep.
    pub fn to_kept(self) -> Kept {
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

/// Whose a lock is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockState {
    /// The server's, under this stateid.
    Server(Stateid),
    /// One the server does not have: the holder's name for it.
    Holder(u64),
}

/// The locks of one owner under an open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locks {
    /// The program's name for the owner.
    pub owner: LockOwner,
    /// Who has them.
    pub state: LockState,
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
    /// The server ended the client that had it, and it held no lock: it is
    /// opened again before its next use.
    Reopen,
    /// Opened under a grant, without the server.
    Local {
        /// The node it is of.
        node: NodeId,
        /// The grant it was opened under, which a file left with no name is
        /// still covered by.
        grant: GrantId,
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
