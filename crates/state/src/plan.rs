//! What `step` takes in and hands out around the disk and the network.

use crate::reply::{Res, Status};
use crate::types::{ClientId, RequestId, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::admission::Principal;
use glidenfs_kernels::grace::Kind;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Owner {
    Request(RequestId),
    /// A record write no request owns. At most one per client at a time.
    Client(ClientId),
    /// The deletion of one record grace gave up on. At most one at a time.
    Grace(usize),
}

/// Names who a plan is for. It cannot be built or copied outside this crate,
/// so a plan is finished at most once.
#[derive(Debug, Eq, Hash, PartialEq)]
#[cfg_attr(test, derive(Clone))]
pub struct Ticket(pub(crate) Owner);

/// What kind of object a handle names.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ObjectKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A FIFO, socket or device.
    Special,
}

/// Where a change to names is made.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct At<T: Types> {
    /// The directory.
    pub dir: T::Object,
    /// Its pinning descriptor.
    pub pin: T::Fd,
    /// The name in it.
    pub name: T::Name,
}

/// An object found or made, with a descriptor that pins it. State takes the
/// descriptor: it keeps it or returns it in `Outcome::retired`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Entry<T: Types> {
    /// Identity.
    pub object: T::Object,
    /// Kind.
    pub kind: ObjectKind,
    /// The pin.
    pub fd: T::Fd,
}

/// How to take back a change that was made (design: "What can and cannot be
/// undone").
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Undo<T: Types> {
    /// Remove a name this request made, and flush.
    Unlink {
        /// Where.
        at: At<T>,
        /// The name is a directory's.
        directory: bool,
    },
    /// Move back what a rename without a target moved, and flush.
    RenameBack {
        /// Where it is now.
        now: At<T>,
        /// Where it was.
        was: At<T>,
    },
}

/// The closed list of things the server does to a disk or a network.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Work<T: Types> {
    /// Look up one or two names. A missing name is `None`, not an error.
    Lookup {
        /// First name.
        first: At<T>,
        /// Second name.
        second: Option<At<T>>,
    },
    /// Make an object that no name in the export shows yet, its attributes
    /// set. Nothing is flushed: `Publish` commits both.
    Build {
        /// The pin of the directory it will appear in.
        dir: T::Fd,
        /// That directory.
        parent: T::Object,
        /// The name the object may be made under at once ([`Done::Named`]),
        /// where the arguments State does not see allow it. Never for an
        /// exclusive create.
        name: Option<T::Name>,
    },
    /// Give a built object its name and flush the directory. Never replaces.
    Publish {
        /// Where.
        at: At<T>,
        /// Its private name. A regular file has none.
        staged: Option<T::Name>,
        /// Its data descriptor, when it is a file.
        data: Option<T::Fd>,
    },
    /// Remove a built object that will not be published.
    Discard {
        /// Its private name.
        at: At<T>,
        /// It is a directory.
        directory: bool,
    },
    /// Take a change back and flush.
    Undo(Undo<T>),
    /// Open an existing file for an OPEN by name, checking an exclusive
    /// create's verifier and truncating as asked, and flush what changed.
    OpenData {
        /// The file's pin.
        object: T::Fd,
        /// The directory's pin, to flush for an exclusive create's replay.
        parent: T::Fd,
        /// Access.
        access: u32,
        /// Truncate to zero.
        truncate: bool,
    },
    /// Open a file by handle.
    OpenFile {
        /// File.
        file: T::Object,
        /// Its pin.
        pin: T::Fd,
        /// Access the descriptor needs.
        access: u32,
    },
    /// Add a name to an object and flush the directory.
    Link {
        /// The object's pin.
        object: T::Fd,
        /// Where.
        at: At<T>,
    },
    /// Remove a name and flush.
    Remove {
        /// Where.
        at: At<T>,
        /// The name is a directory's.
        directory: bool,
    },
    /// Rename and flush both directories.
    Rename {
        /// From.
        from: At<T>,
        /// To.
        to: At<T>,
    },
    /// Set the request's attributes and flush. A part that applied before an
    /// error is `Done::Ok`; the server keeps the error.
    SetAttr {
        /// The object.
        object: T::Object,
        /// Its pin.
        pin: T::Fd,
        /// The open's descriptor, when the size is set under one.
        fd: Option<T::Fd>,
        /// The size is set.
        size: bool,
    },
    /// List a directory, under a shared claim on it.
    List {
        /// Directory.
        dir: T::Object,
        /// Its pin.
        pin: T::Fd,
    },
    /// Read. Without a descriptor the file is opened for this request.
    Read {
        /// File.
        file: T::Object,
        /// Its pin.
        pin: T::Fd,
        /// The open's descriptor.
        fd: Option<T::Fd>,
    },
    /// Write the request's bytes: open the witness if asked, write, and if
    /// `sync` flush, then flush the pending writes through `drain`.
    Write {
        /// File.
        file: T::Object,
        /// Its pin.
        pin: T::Fd,
        /// The open's descriptor.
        fd: Option<T::Fd>,
        /// Open a descriptor BEFORE writing and return it: it will hear of a
        /// failed writeback of this write. If it cannot be opened, flush.
        witness: bool,
        /// Flush before answering.
        sync: bool,
        /// Then flush through this witness of earlier writes.
        drain: Option<T::Fd>,
    },
    /// Flush one file.
    Flush {
        /// File.
        file: T::Object,
        /// Its pin.
        pin: T::Fd,
        /// The witness of the writes to flush; without one, open afresh.
        witness: Option<T::Fd>,
    },
    /// Record a client as confirmed, in one disk change that also forgets the
    /// incarnation it replaces.
    Confirm {
        /// The new record.
        client: ClientId,
        /// Its co_ownerid.
        owner: Vec<u8>,
        /// Its co_verifier.
        verifier: u64,
        /// Who established it.
        principal: Principal,
        /// The record it replaces.
        replaces: Option<ClientId>,
    },
    /// Write a client's recovery record, or delete it.
    Record {
        /// The client.
        client: ClientId,
        /// Its co_ownerid.
        owner: Vec<u8>,
        /// Its co_verifier.
        verifier: u64,
        /// Who established it.
        principal: Principal,
        /// What it may do after a restart; `None` deletes the record.
        kind: Option<Kind>,
    },
    /// Delete the record of a client that did not reclaim in time.
    Expire {
        /// Its place in `Recovery::records`.
        record: usize,
    },
}

/// Work to run. Its result comes back through `State::finished` with the
/// ticket.
#[must_use]
#[derive(Debug, Eq, Hash, PartialEq)]
#[cfg_attr(test, derive(Clone))]
pub struct Plan<T: Types> {
    /// Names who it is for.
    pub ticket: Ticket,
    /// What to do.
    pub work: Work<T>,
}

/// How a plan ended.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Done<T: Types> {
    /// The names' current targets.
    Found([Option<Entry<T>>; 2]),
    /// The target is one the operation's arguments refuse, such as an
    /// exclusive create whose verifier differs. Nothing changed.
    Refused(Status),
    /// Built where no name shows it.
    Built {
        /// The object.
        entry: Entry<T>,
        /// Its private name.
        staged: Option<T::Name>,
        /// Its data descriptor, when it is a file.
        data: Option<T::Fd>,
    },
    /// [`Work::Build`] made the object under its name, in one call, and
    /// flushed the directory.
    Named {
        /// The object.
        entry: Entry<T>,
        /// Its data descriptor, when it is a file.
        data: Option<T::Fd>,
    },
    /// The name [`Work::Build`] was to make is there: nothing changed, look
    /// again.
    Taken,
    /// Opened.
    Opened(T::Fd),
    /// Written.
    Wrote {
        /// The witness the plan was asked to open.
        witness: Option<T::Fd>,
        /// Flushed before answering, asked for or because no witness could
        /// be opened.
        synced: bool,
        /// Some byte was stored: a WRITE of none leaves the file as it was
        /// (§18.32.3).
        changed: bool,
    },
    /// A name is gone, or a rename replaced one; `last` when it was that
    /// object's last.
    Gone {
        /// No name is left.
        last: bool,
    },
    /// Durable success.
    Ok,
    /// Failed, nothing changed.
    Err,
    /// The change was made and a later step, not a flush, failed.
    Late,
    /// A flush failed: the change is visible and may not survive.
    FlushFailed,
}

/// How a request's operation stands.
#[derive(Debug, Eq, Hash, PartialEq)]
pub enum Turn<T: Types> {
    /// It has its result.
    Done(Res<T>),
    /// Run this, then call `finished`.
    Run(Plan<T>),
}

/// One thing a change made outside any plan moved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Moved<O> {
    /// An object's bytes, attributes or link count.
    Object(O),
    /// A directory's entries.
    Directory(O),
    /// A name of `object` in `dir` went, its last one when `last`.
    Name {
        /// Where the name was.
        dir: O,
        /// What it named.
        object: O,
        /// Whether it was its last name.
        last: bool,
    },
}

/// What one call into State asks of the server.
#[must_use]
#[derive(Debug)]
pub struct Outcome<T: Types> {
    /// Requests that moved: the caller's own and any it woke. A request that
    /// is in none of a call's turns is parked.
    pub turns: Vec<(RequestId, Turn<T>)>,
    /// Plans no request owns.
    pub plans: Vec<Plan<T>>,
    /// Descriptors to close, after unlocking.
    pub retired: Vec<T::Fd>,
    /// Cached replies to drop, after unlocking.
    pub replies: Vec<T::Reply>,
    /// Sessions that ended in this call, by any path.
    pub ended: Vec<SessionId>,
    /// A table this call found full and refused for, for the operator.
    pub full: Option<Table>,
}

/// A table whose refusals are counted (ARCHITECTURE.md).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Table {
    /// OPEN records.
    Opens,
    /// The recovery book's places.
    ClientPlaces,
    /// Lock stateids.
    LockStates,
    /// Locked byte ranges.
    Ranges,
}

impl<T: Types> Default for Outcome<T> {
    fn default() -> Self {
        Self {
            turns: Vec::new(),
            plans: Vec::new(),
            retired: Vec::new(),
            replies: Vec::new(),
            ended: Vec::new(),
            full: None,
        }
    }
}

impl<T: Types> Outcome<T> {
    /// Take `id`'s turn out. `None` means it is parked.
    pub fn take(&mut self, id: RequestId) -> Option<Turn<T>> {
        let at = self.turns.iter().position(|(other, _)| *other == id)?;
        self.turns.drain(at..=at).next().map(|(_, turn)| turn)
    }
}
