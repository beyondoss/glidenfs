//! The arguments and results of each procedure.
use super::{Change, Cursor, GrantId, OwnerId, Position, SessionId};
use crate::{
    attr::{Attr, Time},
    codec::{Handle, Name, Target, Xdr, record},
    xdr::{Coded, Input, Malformed, Output},
};

record! {
    /// HELLO: who is calling.
    #[derive(Copy)]
    HelloArgs {
        /// [`super::VERSION`] as the holder speaks it.
        version: u32,
        /// The NFS session.
        session: SessionId,
        /// The holder.
        owner: OwnerId,
        /// Its boot and the last change it holds of an earlier call, else 0.
        at: Position,
    }
}

/// HELLO's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hello {
    /// The server speaks the holder's version.
    Welcome {
        /// The last change of this owner the server applied.
        applied: Position,
        /// Every grant of this owner. One it does not know of came from a
        /// reply it lost: it releases it.
        held: Vec<GrantId>,
    },
    /// It does not: this is the one it speaks.
    Version(u32),
}

impl<'a> Xdr<'a> for Hello {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        match self {
            Self::Welcome { applied, held } => {
                out.word(0);
                applied.encode(out)?;
                held.encode(out)
            }
            Self::Version(version) => {
                out.words(&[1, *version]);
                Ok(())
            }
        }
    }
    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        Ok(match x.word()? {
            0 => Self::Welcome {
                applied: Position::decode(x)?,
                held: Vec::decode(x)?,
            },
            1 => Self::Version(x.word()?),
            _ => return Err(Malformed),
        })
    }
}

record! {
    /// GRANT: own the folder or file.
    GrantArgs<'a> {
        /// The caller.
        session: SessionId,
        /// What to own.
        handle: Handle<'a>,
    }
}

record! {
    /// What a grant is good for. A call that needs more than is left crosses.
    #[derive(Copy)]
    Room {
        /// Opens.
        opens: u64,
        /// Byte-range and whole-file locks.
        locks: u64,
        /// Blocks of 4 KiB.
        blocks: u64,
        /// New files and folders.
        inodes: u64,
    }
}

record! {
    /// A grant made.
    Granted {
        /// The grant.
        grant: GrantId,
        /// The last change of this owner the server applied: the next follows.
        applied: Position,
        /// The fileids from the export root to the lent folder, both included:
        /// the server may lend a folder above the one asked for.
        node: Vec<u64>,
        /// What the server set aside for it.
        room: Room,
    }
}

record! {
    /// META: a page of what is under a grant.
    #[derive(Copy)]
    MetaArgs {
        /// The caller.
        session: SessionId,
        /// The grant.
        grant: GrantId,
        /// Zero, then [`Page::next`].
        cursor: Cursor,
    }
}

record! {
    /// One name under a grant. A folder is listed before what is in it.
    #[derive(Copy)]
    Node<'a> {
        /// The fileid of the folder that has the name; 0 for the grant's root.
        parent: u64,
        /// Empty for the grant's root.
        name: Name<'a>,
        /// The object.
        handle: Handle<'a>,
        /// Its attributes.
        attr: Attr,
        /// A symbolic link's text, else empty.
        target: Target<'a>,
    }
}

record! {
    /// A page of META, at most [`crate::codec::TRANSFER`] bytes.
    Page<'a> {
        /// Names, with their objects.
        nodes: Vec<Node<'a>>,
        /// Where the next page starts; none after the last.
        next: Option<Cursor>,
    }
}

record! {
    /// APPLY: the change at one position of the holder's log.
    #[derive(Copy)]
    ApplyArgs<'a> {
        /// The caller.
        session: SessionId,
        /// The grant the change was made under.
        grant: GrantId,
        /// Its position.
        at: Position,
        /// When the program made it, which the object's times are set to.
        time: Time,
        /// The change.
        change: Change<'a>,
    }
}

record! {
    /// The change is taken. APPLY is streamed, so this may name an earlier one.
    #[derive(Copy)]
    Applied {
        /// The end of the unbroken run of finished changes.
        upto: Position,
    }
}

record! {
    /// SYNC: answer when everything up to here is durable.
    #[derive(Copy)]
    SyncArgs {
        /// The caller.
        session: SessionId,
        /// The position an fsync, a take back or a full log asks for.
        upto: Position,
    }
}

record! {
    /// RELEASE: give a grant back; all its changes are durable.
    #[derive(Copy)]
    ReleaseArgs {
        /// The caller.
        session: SessionId,
        /// The grant.
        grant: GrantId,
    }
}

record! {
    /// RECALL: give this grant back.
    #[derive(Copy)]
    Recall {
        /// The grant.
        grant: GrantId,
    }
}

record! {
    /// PROCEED: a call about this object that was answered NFS4ERR_DELAY may
    /// be made again. An empty handle: every such call may.
    #[derive(Copy)]
    Proceed<'a> {
        /// The object.
        handle: Handle<'a>,
    }
}
