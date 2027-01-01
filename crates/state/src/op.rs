//! The operations that touch shared state. The server runs every other one
//! itself, and keeps the current and saved filehandle and stateid: what an
//! operation here names is already resolved.

use crate::reply::Status;
use crate::types::{Channel, ClientId, SessionId, Types};
use alloc::vec::Vec;

/// The most operations one COMPOUND carries, SEQUENCE included.
pub const MAX_OPS: u32 = 16;

/// RFC 8881 §3.1: NFS4_OPAQUE_LIMIT, the longest owner.
pub const MAX_OWNER: usize = 1024;

/// A stateid. `other` 0 stands for all zero bits and `u64::MAX` for all ones;
/// the server issues neither (RFC 8881 §8.2.3).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StateId {
    /// seqid.
    pub seq: u32,
    /// other.
    pub other: u64,
}

impl StateId {
    /// No open state goes with the request.
    pub const ANONYMOUS: Self = Self { seq: 0, other: 0 };
    /// The one this COMPOUND last produced (§16.2.3.1.2).
    pub const CURRENT: Self = Self { seq: 1, other: 0 };
    /// READ bypass, treated as anonymous here.
    pub const BYPASS: Self = Self {
        seq: u32::MAX,
        other: u64::MAX,
    };
    /// What CLOSE returns (§18.2.4).
    pub const INVALID: Self = Self {
        seq: u32::MAX,
        other: 0,
    };

    pub(crate) fn special(self) -> bool {
        self.other == 0 || self.other == u64::MAX
    }
}

/// `createhow4` of an OPEN (RFC 8881 §18.16.1).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum How {
    /// OPEN4_NOCREATE.
    Existing,
    /// UNCHECKED4.
    Unchecked,
    /// GUARDED4.
    Guarded,
    /// EXCLUSIVE4 and EXCLUSIVE4_1. The server holds the verifier.
    Exclusive,
}

/// How durable a WRITE is, or was asked to be (§18.32.3).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Stable {
    /// UNSTABLE4.
    Unstable,
    /// DATA_SYNC4 or FILE_SYNC4.
    FileSync,
}

/// The share a client asks an OPEN for (§18.16).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Share {
    /// Access, 1 to 3.
    pub access: u32,
    /// Deny, 0 to 3.
    pub deny: u32,
}

/// What a SETATTR sets, as far as State's rules tell apart.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Sets {
    /// The size, and at most times: a write under the stateid (§18.30.3).
    Size,
    /// The size with the mode or an owner, which say who may open the file.
    SizeAndAccess,
    /// No size.
    Attributes,
}

/// `locker4` (§18.10.3).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Locker {
    /// The first lock of a lock-owner under an open.
    New {
        /// The open's stateid.
        open: StateId,
        /// lock_owner.
        owner: Vec<u8>,
    },
    /// A lock stateid.
    Existing(StateId),
}

/// An operation on shared state.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Op<T: Types> {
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
        /// A random ID for a record this makes.
        fresh: ClientId,
    },
    /// CREATE_SESSION.
    CreateSession {
        /// csa_clientid.
        client: ClientId,
        /// csa_sequence.
        serial: u32,
        /// csa_fore_chan_attrs as offered.
        fore: Channel,
        /// csa_back_chan_attrs.
        back: Channel,
        /// CREATE_SESSION4_FLAG_CONN_BACK_CHAN.
        backchannel: bool,
        /// csa_cb_program and csa_sec_parms, or why the server refuses them.
        /// A refusal is this CREATE_SESSION's result and is cached like one.
        callback: Result<T::Callback, Status>,
        /// A random ID for the session this makes.
        fresh: SessionId,
    },
    /// DESTROY_SESSION.
    DestroySession {
        /// The target.
        session: SessionId,
        /// It is the last operation of its COMPOUND.
        last: bool,
    },
    /// BIND_CONN_TO_SESSION.
    BindConn {
        /// The session.
        session: SessionId,
        /// The connection is to carry callbacks too.
        backchannel: bool,
    },
    /// BACKCHANNEL_CTL, on the request's own session.
    BackchannelCtl {
        /// The new program and credential.
        callback: T::Callback,
    },
    /// DESTROY_CLIENTID.
    DestroyClientId {
        /// The target.
        client: ClientId,
    },
    /// OPEN by name, CLAIM_NULL. State decides `how`; the attributes of a new
    /// file stay with the server.
    Open {
        /// Directory.
        dir: T::Object,
        /// Name.
        name: T::Name,
        /// open_owner.
        owner: Vec<u8>,
        /// Share asked for.
        share: Share,
        /// Whether and how to create.
        how: How,
        /// createattrs size 0.
        truncate: bool,
    },
    /// OPEN of a file by handle: CLAIM_FH, or CLAIM_PREVIOUS to reclaim.
    OpenFh {
        /// The file.
        file: T::Object,
        /// open_owner.
        owner: Vec<u8>,
        /// Share asked for.
        share: Share,
        /// CLAIM_PREVIOUS.
        reclaim: bool,
        /// The client's mount already holds this open under a lent folder
        /// ([`Request::Held`](glidenfs_kernels::grace::Request::Held)).
        held: bool,
    },
    /// CLOSE.
    Close {
        /// The current file.
        file: T::Object,
        /// The open's stateid.
        stateid: StateId,
    },
    /// OPEN_DOWNGRADE.
    Downgrade {
        /// The current file.
        file: T::Object,
        /// The open's stateid.
        stateid: StateId,
        /// What to keep.
        share: Share,
    },
    /// LOCK.
    Lock {
        /// The current file.
        file: T::Object,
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
        /// As [`Op::OpenFh`]'s.
        held: bool,
    },
    /// LOCKT.
    LockTest {
        /// The current file.
        file: T::Object,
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
        /// The current file.
        file: T::Object,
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
    /// READ.
    Read {
        /// The current file.
        file: T::Object,
        /// An open, lock or special stateid.
        stateid: StateId,
    },
    /// WRITE. The bytes and their place stay with the server.
    Write {
        /// The current file.
        file: T::Object,
        /// An open, lock or anonymous stateid.
        stateid: StateId,
        /// What the client asks to be durable.
        stable: Stable,
    },
    /// SETATTR. Which attributes stays with the server.
    SetAttr {
        /// The current object.
        object: T::Object,
        /// An open, lock or anonymous stateid.
        stateid: StateId,
        /// What is set.
        sets: Sets,
    },
    /// COMMIT.
    Commit {
        /// The current file.
        file: T::Object,
    },
    /// READDIR: one page is of one state of the directory.
    List {
        /// Directory.
        dir: T::Object,
    },
    /// CREATE of a non-regular object. What kind stays with the server.
    Create {
        /// Directory.
        dir: T::Object,
        /// Name.
        name: T::Name,
    },
    /// LINK.
    Link {
        /// The existing object.
        object: T::Object,
        /// Target directory.
        dir: T::Object,
        /// New name.
        name: T::Name,
    },
    /// REMOVE.
    Remove {
        /// Directory.
        dir: T::Object,
        /// Name.
        name: T::Name,
    },
    /// RENAME.
    Rename {
        /// Source directory.
        from: T::Object,
        /// Old name.
        name: T::Name,
        /// Target directory.
        to: T::Object,
        /// New name.
        newname: T::Name,
    },
}

impl<T: Types> Op<T> {
    /// The current file, for an operation on it.
    pub(crate) fn file(&self) -> Option<T::Object> {
        match self {
            Self::OpenFh { file, .. }
            | Self::Close { file, .. }
            | Self::Downgrade { file, .. }
            | Self::Lock { file, .. }
            | Self::LockTest { file, .. }
            | Self::Unlock { file, .. }
            | Self::Read { file, .. }
            | Self::Write { file, .. }
            | Self::Commit { file } => Some(*file),
            Self::SetAttr { object, .. } => Some(*object),
            _ => None,
        }
    }

    /// The objects the operation names: it needs their handles.
    pub(crate) fn names(&self, object: T::Object) -> bool {
        let named = match self {
            Self::Open { dir, .. }
            | Self::Create { dir, .. }
            | Self::Remove { dir, .. }
            | Self::List { dir } => [Some(*dir), None],
            Self::Link { object, dir, .. } => [Some(*object), Some(*dir)],
            Self::Rename { from, to, .. } => [Some(*from), Some(*to)],
            _ => [self.file(), None],
        };
        named.contains(&Some(object))
    }
}
