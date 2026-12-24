//! The ownership program: the second RPC program on the NFS port, over which a
//! holder is granted a folder, reads it, and sends its changes.
//!
//! The holder's first call is HELLO, which names the version it speaks, itself
//! and its boot under a live NFS session; the server binds the owner to that
//! session's client. No call waits at the server: one that cannot run yet is
//! answered NFS4ERR_DELAY at once, and the server calls the holder
//! ([`procedure::PROCEED`]) on the same connection when it may be asked again.
//! A grant the server wants back it asks for the same way
//! ([`procedure::RECALL`]), resent until answered.
//!
//! The message that creates an object is not here yet: how it names the new
//! object is still being measured.
mod entry;
mod messages;
pub use entry::{Change, SetAttr, SetTime};
pub use messages::{
    Applied, ApplyArgs, GrantArgs, Granted, Hello, HelloArgs, MetaArgs, Node, Page, Proceed,
    Recall, ReleaseArgs, Room, SyncArgs,
};

use crate::{
    codec::{Xdr, id, record},
    status::OK,
    xdr::{Coded, Input, Malformed, Output, Status},
};

/// The program number, in the range RFC 5531 §12 leaves to users.
pub const PROGRAM: u32 = 0x2047_4e46;
/// Its one version, which [`HelloArgs`] carries too.
pub const VERSION: u32 = 1;

/// The procedures, as arguments to results.
pub mod procedure {
    /// Nothing.
    pub const NULL: u32 = 0;
    /// [`super::HelloArgs`] to [`super::Hello`].
    pub const HELLO: u32 = 1;
    /// [`super::GrantArgs`] to `Option<`[`super::Granted`]`>`, `None` when
    /// refused: carry on with plain NFS.
    pub const GRANT: u32 = 2;
    /// [`super::MetaArgs`] to [`super::Page`].
    pub const META: u32 = 3;
    /// [`super::ApplyArgs`] to [`super::Applied`].
    pub const APPLY: u32 = 4;
    /// [`super::SyncArgs`] to [`super::Position`], the durable one.
    pub const SYNC: u32 = 5;
    /// [`super::ReleaseArgs`] to nothing.
    pub const RELEASE: u32 = 6;
    /// [`super::SessionId`] to nothing.
    pub const SLEEP: u32 = 7;
    /// [`super::SessionId`] to nothing.
    pub const WOKE: u32 = 8;
    /// Server to holder: [`super::Recall`] to nothing.
    pub const RECALL: u32 = 9;
    /// Server to holder: [`super::Proceed`] to nothing.
    pub const PROCEED: u32 = 10;
}

id! {
    /// The NFSv4.1 session a call is made under.
    SessionId([u8; 16])
}
id! {
    /// 128 random bits, made with the holder's journal.
    OwnerId([u8; 16])
}
id! {
    /// Names a grant; never given twice.
    GrantId(u64)
}
id! {
    /// One boot of the holder's guest; only rises.
    Boot(u64)
}
id! {
    /// A change's place in one boot's log: the first is 1.
    Seq(u64)
}
id! {
    /// Where the next page of META starts.
    Cursor(u64)
}

record! {
    /// A place in a holder's log. No two changes ever have the same one.
    #[derive(Copy, Default, PartialOrd, Ord, Hash)]
    Position {
        /// The boot that made the change.
        boot: Boot,
        /// Its place in that boot.
        seq: Seq,
    }
}

/// What a call of the holder's comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    /// The procedure's result.
    Done(T),
    /// Not done: NFS4ERR_DELAY until the server calls PROCEED, NFS4ERR_STALE
    /// when the grant is gone, or why the call is not accepted.
    Refused(Status),
    /// The server could not apply the change at `at` and applies nothing after
    /// it. Every later call of this owner is answered so: the holder is lost.
    Failed {
        /// The change that failed.
        at: Position,
        /// What the file system said.
        status: Status,
    },
}

/// The discriminant of [`Answer::Failed`]. Zero is NFS4_OK; a refusal is its
/// own status, none of which is this.
const FAILED: u32 = u32::MAX;

impl<'a, T: Xdr<'a>> Xdr<'a> for Answer<T> {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        match self {
            Self::Done(value) => {
                out.word(OK.0);
                value.encode(out)
            }
            Self::Refused(status) if *status == OK || status.0 == FAILED => Err(Malformed),
            Self::Refused(status) => {
                out.word(status.0);
                Ok(())
            }
            Self::Failed { at, status } => {
                out.word(FAILED);
                at.encode(out)?;
                out.word(status.0);
                Ok(())
            }
        }
    }
    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        Ok(match x.word()? {
            word if word == OK.0 => Self::Done(T::decode(x)?),
            FAILED => Self::Failed {
                at: Position::decode(x)?,
                status: Status(x.word()?),
            },
            word => Self::Refused(Status(word)),
        })
    }
}

#[cfg(test)]
mod tests;
