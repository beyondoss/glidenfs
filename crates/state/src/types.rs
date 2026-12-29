//! The server's types, and the names State gives out itself.

use core::fmt::Debug;
use core::hash::Hash;
use glidenfs_kernels::admission::Principal;

/// What State is generic over. It compares and stores these and nothing else.
pub trait Types: Copy + Debug + Eq + Hash + Ord {
    /// Names an object: a file, directory, symlink or special file. A rename's
    /// victim may be any of them, so there is one name for all.
    type Object: Copy + Debug + Hash + Ord;
    /// A name inside a directory.
    type Name: Clone + Debug + Eq + Hash;
    /// A descriptor: a handle's pin, an open's data descriptor or an errseq
    /// witness. State lets go of one only through `Outcome::retired`, so its
    /// `Drop` never runs inside State.
    type Fd: Clone + Debug + Eq + Hash;
    /// A cached reply, let go of only through `Outcome::replies`.
    type Reply: Clone + Debug + Eq + Hash;
    /// A backchannel's program and credential.
    type Callback: Clone + Debug + Eq + Hash;
}

macro_rules! ids {
    ($($(#[$doc:meta])* $name:ident($inner:ty);)*) => {$(
        $(#[$doc])*
        #[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(pub $inner);
    )*};
}
ids! {
    /// A client ID.
    ClientId(u64);
    /// A session ID.
    SessionId(u128);
    /// A connection.
    Conn(u64);
}

/// The user an AUTH_SYS credential names (RFC 5531 §8.2).
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Default, Eq, Hash, PartialEq,
)]
pub struct User {
    /// uid.
    pub uid: u32,
    /// gid.
    pub gid: u32,
    /// Supplementary groups.
    pub gids: [u32; 16],
}

/// Who sent a request.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Caller {
    /// The admitted principal.
    pub principal: Principal,
    /// The AUTH_SYS user, under that flavor.
    pub user: Option<User>,
}

/// Where a running or waiting request is kept: its slot, or the connection
/// that sent it without one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Key {
    /// A slot of a session.
    Slot(SessionId, u32),
    /// A request without SEQUENCE.
    Bare(Conn),
}

/// Names an admitted request. The server keeps a parked request under it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RequestId {
    pub(crate) key: Key,
    pub(crate) serial: u32,
}

/// An admitted request. `complete` consumes it, so a request is answered at
/// most once.
#[derive(Debug, Eq, Hash, PartialEq)]
#[cfg_attr(test, derive(Clone))]
pub struct Handle(pub(crate) RequestId);

impl Handle {
    /// The name `Outcome::turns` uses for this request.
    pub fn id(&self) -> RequestId {
        self.0
    }
}

/// The limits negotiated for one channel of a session (§18.36.3).
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Default, Eq, Hash, PartialEq,
)]
pub struct Channel {
    /// ca_maxrequestsize.
    pub request: u32,
    /// ca_maxresponsesize.
    pub response: u32,
    /// ca_maxresponsesize_cached.
    pub cached: u32,
    /// ca_maxoperations.
    pub ops: u32,
    /// ca_maxrequests.
    pub slots: u32,
}
