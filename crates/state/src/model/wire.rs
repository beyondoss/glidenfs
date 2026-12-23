//! What the model's clients send and hear: the requests as the server decodes
//! them, before it resolves the current filehandle and stateid.

use crate::ObjectKind;
use crate::op::{How, Locker, Share, Stable, StateId};
use crate::reply::{Flags, Status};
use crate::types::{Caller, ClientId, Conn, Key, SessionId, Types};
use glidenfs_kernels::session_replay::Identity;
use std::vec::Vec;

/// The model's types: small numbers.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum M {}

impl Types for M {
    type Object = u8;
    type Name = u8;
    type Fd = u8;
    type Reply = Reply;
    type Callback = u8;
}

pub type Res = crate::reply::Res<M>;

/// An operation.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Op {
    /// EXCHANGE_ID.
    ExchangeId {
        /// co_ownerid, at most `MAX_OWNER` bytes.
        owner: Vec<u8>,
        /// co_verifier.
        verifier: u64,
        /// EXCHGID4_FLAG_UPD_CONFIRMED_REC_A.
        update: bool,
        /// `spo_must_enforce` when SP4_MACH_CRED was asked for.
        machine: Option<u64>,
    },
    /// CREATE_SESSION.
    CreateSession {
        /// csa_clientid.
        client: ClientId,
        /// csa_sequence.
        serial: u32,
        /// Fore channel slots offered.
        slots: u32,
        /// The server refuses the callback offer.
        bad_callback: bool,
        /// CREATE_SESSION4_FLAG_CONN_BACK_CHAN.
        backchannel: bool,
    },
    /// DESTROY_SESSION.
    DestroySession {
        /// The target.
        session: SessionId,
    },
    /// BIND_CONN_TO_SESSION.
    BindConn {
        /// The session.
        session: SessionId,
        /// The connection is to carry callbacks too.
        backchannel: bool,
    },
    /// DESTROY_CLIENTID.
    DestroyClientId {
        /// The target.
        client: ClientId,
    },
    /// SETATTR of the mode or the owner, with real owners.
    Chmod {
        /// The new mode.
        mode: u32,
    },
    /// SETATTR of the owner.
    Chown {
        /// The new uid.
        uid: u32,
    },
    /// PUTFH of an object; the server resolves a handle that was given up.
    PutFh {
        /// The object.
        file: u8,
    },
    /// OPEN by name, CLAIM_NULL.
    Open {
        /// Directory.
        dir: u8,
        /// Name.
        name: u8,
        /// open_owner.
        owner: Vec<u8>,
        /// Share asked for.
        share: Share,
        /// createhow4.
        how: How,
        /// createattrs size 0.
        truncate: bool,
    },
    /// OPEN of the current file: CLAIM_FH, or CLAIM_PREVIOUS to reclaim.
    OpenFh {
        /// open_owner.
        owner: Vec<u8>,
        /// Share asked for.
        share: Share,
        /// CLAIM_PREVIOUS.
        reclaim: bool,
    },
    /// CLOSE.
    Close {
        /// The open's stateid.
        stateid: StateId,
    },
    /// OPEN_DOWNGRADE.
    Downgrade {
        /// The open's stateid.
        stateid: StateId,
        /// What to keep.
        share: Share,
    },
    /// LOCK.
    Lock {
        /// Who.
        locker: Locker,
        /// First byte.
        offset: u64,
        /// Bytes, all ones for "to end of file".
        length: u64,
        /// A write lock.
        write: bool,
        /// A reclaim.
        reclaim: bool,
    },
    /// LOCKT.
    LockTest {
        /// lock_owner.
        owner: Vec<u8>,
        /// First byte.
        offset: u64,
        /// Bytes.
        length: u64,
        /// A write lock.
        write: bool,
    },
    /// LOCKU.
    Unlock {
        /// The lock stateid.
        stateid: StateId,
        /// First byte.
        offset: u64,
        /// Bytes.
        length: u64,
    },
    /// FREE_STATEID.
    FreeStateid {
        /// The stateid.
        stateid: StateId,
    },
    /// TEST_STATEID.
    TestStateid {
        /// The stateids.
        stateids: Vec<StateId>,
    },
    /// RECLAIM_COMPLETE, global.
    ReclaimComplete,
    /// READ of the current file.
    Read {
        /// An open, lock or special stateid.
        stateid: StateId,
    },
    /// WRITE to the current file.
    Write {
        /// An open, lock or anonymous stateid.
        stateid: StateId,
        /// What the client asks to be durable.
        stable: Stable,
    },
    /// SETATTR of the current object; the size is set to zero.
    SetAttr {
        /// An open, lock or anonymous stateid.
        stateid: StateId,
        /// The size is among what is set.
        size: bool,
    },
    /// COMMIT of the current file.
    Commit,
    /// GETATTR of the current object: `State::report_change`, the read, then
    /// `State::still_speaks_for`, each its own step.
    GetAttr,
    /// READDIR.
    List {
        /// Directory.
        dir: u8,
    },
    /// LOOKUP: the server's own, then `State::found`.
    Lookup {
        /// Directory.
        dir: u8,
        /// Name.
        name: u8,
    },
    /// CREATE of a non-regular object.
    Create {
        /// Directory.
        dir: u8,
        /// Name.
        name: u8,
        /// What to make.
        kind: ObjectKind,
    },
    /// LINK of the current object.
    Link {
        /// Target directory.
        dir: u8,
        /// New name.
        name: u8,
    },
    /// REMOVE.
    Remove {
        /// Directory.
        dir: u8,
        /// Name.
        name: u8,
    },
    /// RENAME.
    Rename {
        /// Source directory.
        from: u8,
        /// Old name.
        name: u8,
        /// Target directory.
        to: u8,
        /// New name.
        newname: u8,
    },
}

/// How a request is framed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Header {
    /// No SEQUENCE: one session operation alone.
    Bare,
    /// SEQUENCE first.
    Sequence {
        /// sa_sessionid.
        session: SessionId,
        /// sa_slotid.
        slot: u32,
        /// sa_sequenceid.
        serial: u32,
        /// sa_cachethis.
        cache: bool,
    },
}

/// A request as decoded, before the state is locked.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Call {
    /// The connection it arrived on.
    pub conn: Conn,
    /// Who sent it.
    pub caller: Caller,
    /// A random number for a client or session ID this request may create.
    pub fresh: u64,
    /// SEQUENCE, or not.
    pub header: Header,
    /// `session_replay::identity` of the request bytes, its digest computed
    /// by the caller.
    pub identity: Identity,
    /// The operations after SEQUENCE.
    pub ops: Vec<Op>,
    /// The highest slot the server grants now.
    pub highest_granted: u32,
    /// The server cannot answer it if it has to run.
    pub refuse_run: Option<Status>,
}

/// A COMPOUND's reply.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Reply {
    /// SEQUENCE's own status, `Ok` for a request without one.
    pub sequence: Status,
    /// What SEQUENCE reports.
    pub flags: Flags,
    /// One result per operation that ran.
    pub results: Vec<Res>,
}

impl Reply {
    pub fn new(sequence: Status, results: Vec<Res>) -> Self {
        Self {
            sequence,
            flags: Flags::default(),
            results,
        }
    }
}

/// A reply to send.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Answer {
    /// Connection to send on.
    pub conn: Conn,
    /// The request.
    pub key: Key,
    /// Its sequence ID, zero without SEQUENCE.
    pub serial: u32,
    /// The reply.
    pub reply: Reply,
    /// It ends a request that ran, rather than refusing or replaying one.
    pub ran: bool,
}
