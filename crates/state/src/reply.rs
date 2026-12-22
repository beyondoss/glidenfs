//! What an operation answers.

use crate::op::{Stable, StateId};
use crate::types::{Channel, ClientId, SessionId, Types};
use alloc::vec::Vec;

/// An NFS status. The wire numbers are chosen where the reply is encoded.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[allow(missing_docs)]
pub enum Status {
    Ok,
    NoEnt,
    Exist,
    ShareDenied,
    Denied,
    Locked,
    LockRange,
    LocksHeld,
    OpenMode,
    FileOpen,
    Delay,
    Io,
    Perm,
    Inval,
    NoSpace,
    /// NFS4ERR_DQUOT.
    Quota,
    ServerFault,
    NoFileHandle,
    IsDir,
    NotDir,
    Symlink,
    /// NFS4ERR_WRONG_TYPE.
    WrongType,
    BadStateid,
    OldStateid,
    Expired,
    Grace,
    NoGrace,
    ReclaimConflict,
    CompleteAlready,
    StaleClientId,
    ClidInUse,
    NotSame,
    WrongCred,
    ClientIdBusy,
    BadSession,
    BadSlot,
    SeqMisordered,
    SeqFalseRetry,
    RetryUncached,
    NotOnlyOp,
    OpNotInSession,
    ConnNotBound,
    TooManyOps,
    ReqTooBig,
    RepTooBig,
    RepTooBigToCache,
    /// NFS4ERR_TOOSMALL: a channel no session can run on (§18.36.3).
    TooSmall,
}

/// A directory's change value before and after (`change_info4`). Equal when
/// the operation changed no name in it, both zero when it named none.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Change {
    /// Before.
    pub before: u64,
    /// After.
    pub after: u64,
}

/// One operation's result.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Res<T: Types> {
    /// NFS4_OK with nothing to return.
    Ok,
    /// From OPEN.
    Opened {
        /// The file, now current.
        file: T::Object,
        /// The open's stateid.
        stateid: StateId,
        /// The directory, for an OPEN by name.
        dir: Change,
    },
    /// From CREATE, LINK and REMOVE.
    Changed {
        /// The object made, linked or removed.
        object: T::Object,
        /// The directory.
        dir: Change,
    },
    /// From RENAME.
    Renamed {
        /// Source directory.
        from: Change,
        /// Target directory.
        to: Change,
    },
    /// From WRITE.
    Written {
        /// How durable the bytes are.
        committed: Stable,
    },
    /// From CLOSE, OPEN_DOWNGRADE, LOCK and LOCKU.
    Stateid(StateId),
    /// NFS4ERR_DENIED, from LOCK and LOCKT (§18.10.3).
    Denied {
        /// The holder.
        client: ClientId,
        /// Its lock-owner.
        owner: Vec<u8>,
        /// First byte.
        offset: u64,
        /// Bytes.
        length: u64,
        /// A write lock.
        write: bool,
    },
    /// From TEST_STATEID.
    Tested(Vec<Status>),
    /// From EXCHANGE_ID.
    Client {
        /// eir_clientid.
        client: ClientId,
        /// eir_sequenceid.
        serial: u32,
        /// EXCHGID4_FLAG_CONFIRMED_R.
        confirmed: bool,
        /// The record's `spo_must_enforce` under SP4_MACH_CRED: a confirmed
        /// record keeps what its first EXCHANGE_ID chose (§18.35.3).
        machine: Option<u64>,
    },
    /// From CREATE_SESSION.
    Session {
        /// csr_sessionid.
        session: SessionId,
        /// The fore channel granted.
        fore: Channel,
        /// The back channel.
        back: Channel,
        /// CREATE_SESSION4_FLAG_CONN_BACK_CHAN.
        backchannel: bool,
    },
    /// The operation failed.
    Failed(Status),
}

impl<T: Types> Res<T> {
    /// A COMPOUND stops at its first failed operation.
    pub fn failed(&self) -> bool {
        matches!(self, Res::Failed(_) | Res::Denied { .. })
    }
}

/// `sr_status_flags` (§18.46.3).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Flags {
    /// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED.
    pub revoked: bool,
    /// SEQ4_STATUS_RESTART_RECLAIM_NEEDED.
    pub reclaim_needed: bool,
    /// SEQ4_STATUS_CB_PATH_DOWN_SESSION.
    pub callback_down: bool,
}
