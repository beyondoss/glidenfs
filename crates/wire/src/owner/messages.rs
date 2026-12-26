//! The arguments and results of each procedure.
use super::{
    ADOPTS, CHANGED, Change, Cursor, DEPTH, GRANTS, GrantId, HANDLES, List, Made, NAME_ENTRIES,
    NAMES, NODES, Object, OwnerId, Position, Seq, SessionId,
};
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
    /// The server speaks the holder's version and knows this owner.
    Welcome {
        /// The last change of this owner the server applied.
        applied: Position,
        /// Every grant of this owner. One it does not know of came from a
        /// reply it lost: it releases it.
        held: List<GrantId, GRANTS>,
    },
    /// It holds nothing for this owner: what the holder has of an earlier call
    /// cannot be sent.
    Unknown,
    /// It does not speak the holder's version: this is the one it speaks.
    Version(u32),
    /// [`Self::Welcome`] after a restart: the holder sends its name changes
    /// ([`super::procedure::NAMES`]) before it applies.
    Restarted {
        /// The last change of this owner the server made durable.
        applied: Position,
        /// Every grant of this owner, as in `Welcome`.
        held: List<GrantId, GRANTS>,
    },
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
            Self::Unknown => {
                out.word(2);
                Ok(())
            }
            Self::Restarted { applied, held } => {
                out.word(3);
                applied.encode(out)?;
                held.encode(out)
            }
        }
    }
    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        Ok(match x.word()? {
            0 => Self::Welcome {
                applied: Position::decode(x)?,
                held: List::decode(x)?,
            },
            1 => Self::Version(x.word()?),
            2 => Self::Unknown,
            3 => Self::Restarted {
                applied: Position::decode(x)?,
                held: List::decode(x)?,
            },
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
    /// What the server keeps for one grant of the caller's.
    #[derive(Copy)]
    Kept {
        /// The grant.
        grant: GrantId,
        /// Blocks of 4 KiB.
        blocks: u64,
        /// New files and folders.
        inodes: u64,
    }
}

record! {
    /// SYNC's result.
    Synced {
        /// The last change that is on disk and marked.
        at: Position,
        /// The last change the server had applied when it counted `kept`.
        applied: Seq,
        /// What it keeps for each grant of the caller's: what the changes up to
        /// `applied` took has been set aside again, as far as there is room.
        kept: List<Kept, GRANTS>,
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
        node: List<u64, DEPTH>,
        /// What the server set aside for it.
        room: Room,
        /// The volume's user and group ids are `0..ids`
        /// ([`super::Change::refused`]).
        ids: u32,
        /// The oldest whole second since 1970 the volume keeps of a file's
        /// times, two's complement, as [`crate::attr::Time::seconds`].
        oldest: u64,
        /// The newest, likewise.
        newest: u64,
        /// How many more files deleted while open the server can keep for this
        /// owner ([`super::Change::keeps`]), counted after `applied` was.
        keeps: u64,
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
        nodes: List<Node<'a>, NODES>,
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
    /// The server's handle of an object a CREATE of this owner made.
    #[derive(Copy)]
    Known<'a> {
        /// The name the holder gave it.
        id: Made,
        /// Its handle.
        handle: Handle<'a>,
    }
}

record! {
    /// The change is taken. APPLY is streamed, so this may name an earlier one.
    Applied<'a> {
        /// The end of the unbroken run of finished changes.
        upto: Position,
        /// The handles made that the holder has not yet said it knows
        /// ([`SyncArgs::known`]), oldest first. Repeated until it does.
        made: List<Known<'a>, HANDLES>,
    }
}

/// APPLY's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Apply<'a> {
    /// See [`Applied`].
    Taken(Applied<'a>),
    /// The server cannot tell which folder a file of this change is in, so it
    /// did nothing: the holder looks the file up by name, as plain NFS on its
    /// session, and sends again from here.
    Unplaced {
        /// The change that was not taken.
        at: Position,
    },
}

impl<'a> Xdr<'a> for Apply<'a> {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        match self {
            Self::Taken(applied) => {
                out.word(0);
                applied.encode(out)
            }
            Self::Unplaced { at } => {
                out.word(1);
                at.encode(out)
            }
        }
    }
    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        Ok(match x.word()? {
            0 => Self::Taken(Applied::decode(x)?),
            1 => Self::Unplaced {
                at: Position::decode(x)?,
            },
            _ => return Err(Malformed),
        })
    }
}

record! {
    /// One name change of a holder's log.
    #[derive(Copy)]
    Named<'a> {
        /// Its place in the log. Places rise, within and across pages.
        at: Seq,
        /// A create, rename, link, remove or drop; anything else is refused.
        change: Change<'a>,
    }
}

record! {
    /// NAMES: a page of the name changes a holder still has, after a restart.
    NamesArgs<'a> {
        /// The caller.
        session: SessionId,
        /// How many entries went in earlier pages; 0 starts over.
        before: u32,
        /// No page follows.
        last: bool,
        /// Oldest first.
        names: List<Named<'a>, NAMES>,
    }
}

record! {
    /// NAMES' result.
    NamesMade<'a> {
        /// The handles of what the holder's CREATEs made, on the last page;
        /// empty on the others.
        made: List<Known<'a>, NAME_ENTRIES>,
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
        /// The holder has, in its log, the handle of every object a CREATE at
        /// or before this made, and an earlier `SyncDone` covered it, so it
        /// names none of them by id again: the server may forget them.
        known: Seq,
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
    /// An object as it is after what was done under a grant.
    #[derive(Copy)]
    Changed {
        /// Its inode number.
        fileid: u64,
        /// Its change attribute (§5.8.1.4).
        change: u64,
    }
}

record! {
    /// RELEASE's result: the change attributes of the lent folder, first, and
    /// of what the holder changed, so that it does not take its own changes for
    /// another's. What does not fit is left out, and is read again. Empty when
    /// the grant had already gone.
    Released {
        /// Each object.
        changed: List<Changed, CHANGED>,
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

record! {
    /// An open the holder answered alone, to be made at the server.
    #[derive(Copy)]
    AdoptOpen<'a> {
        /// The holder's name for it, which is its open-owner.
        id: u64,
        /// The file.
        file: Object<'a>,
        /// OPEN4_SHARE_ACCESS_* (RFC 8881 §18.16.1).
        access: u32,
    }
}

record! {
    /// A lock the holder took alone.
    #[derive(Copy)]
    AdoptLock {
        /// The open it was taken under.
        open: u64,
        /// The lock-owner under that open.
        owner: u64,
        /// The first byte.
        offset: u64,
        /// How many; all ones for the rest of the file.
        length: u64,
        /// A write lock.
        write: bool,
    }
}

record! {
    /// ADOPT: a page of the opens and locks under a grant that is being given
    /// back. Asking twice changes nothing.
    AdoptArgs<'a> {
        /// The caller.
        session: SessionId,
        /// The grant.
        grant: GrantId,
        /// Opens, before any lock under them.
        opens: List<AdoptOpen<'a>, ADOPTS>,
        /// Locks under opens of this or an earlier page.
        locks: List<AdoptLock, ADOPTS>,
    }
}

record! {
    /// An open as the server has it.
    #[derive(Copy)]
    AdoptedOpen {
        /// [`AdoptOpen::id`].
        id: u64,
        /// Its stateid.
        stateid: [u8; 16],
        /// The file's change attribute now, so that the holder's own changes
        /// do not look like someone else's.
        change: u64,
    }
}

record! {
    /// The locks of one owner as the server has them.
    #[derive(Copy)]
    AdoptedLock {
        /// [`AdoptLock::open`].
        open: u64,
        /// [`AdoptLock::owner`].
        owner: u64,
        /// The stateid for them.
        stateid: [u8; 16],
    }
}

record! {
    /// ADOPT's result: what this page named.
    Adopted {
        /// Each open.
        opens: List<AdoptedOpen, ADOPTS>,
        /// Each lock-owner that was given a lock.
        locks: List<AdoptedLock, ADOPTS>,
    }
}

record! {
    /// RENEW: the holder lives, and these are its grants.
    RenewArgs {
        /// The caller.
        session: SessionId,
        /// The grants it has.
        grants: List<GrantId, GRANTS>,
    }
}

record! {
    /// What of them the server wants back, and what it no longer counts as
    /// lent.
    Renewed {
        /// Give these back.
        recalled: List<GrantId, GRANTS>,
        /// These are gone.
        stale: List<GrantId, GRANTS>,
    }
}
