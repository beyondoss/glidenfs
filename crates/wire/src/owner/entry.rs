//! One change a holder made, as it sends it and as it keeps it on its disk.
use super::{CANDIDATES, List, NAME_WEIGHT, PLACES};
use crate::{
    attr::Time,
    codec::{Data, Handle, Name, Target, id, record, union},
};
use glidenfs_kernels::ownership::room::Takes;

union! {
    /// A time to set.
    SetTime {
        /// The server's clock.
        0 = Server {},
        /// This one.
        1 = Client {
            /// The time.
            time: Time,
        },
    }
}

record! {
    /// The attributes a change sets; none leaves one as it is.
    #[derive(Copy, Default)]
    SetAttr {
        /// Permission bits.
        mode: Option<u32>,
        /// Owner.
        uid: Option<u32>,
        /// Group.
        gid: Option<u32>,
        /// Length of the data.
        size: Option<u64>,
        /// Last access.
        accessed: Option<SetTime>,
        /// Last change of data.
        modified: Option<SetTime>,
    }
}

id! {
    /// An object the holder made under a grant, named by it before the server
    /// has a handle for it: (owner, this).
    Made(u64)
}

union! {
    /// An object a change names.
    ///
    /// The holder names by handle what it read the CREATE's reply of from this
    /// server instance, or what is durable, and by id only inside the window
    /// (`glidenfs_kernels::ownership::window::naming`). A power cut can undo a
    /// create that is not durable, and the repeat makes another object: its
    /// handle replaces the old one everywhere in the holder.
    Object<'a> {
        /// One the holder has the server's handle of, its CREATE durable.
        0 = Held {
            /// The handle.
            handle: Handle<'a>,
        },
        /// One the holder made, within the window of its CREATE.
        1 = Created {
            /// Its name here.
            id: Made,
        },
    }
}

union! {
    /// What a CREATE makes.
    New<'a> {
        /// A regular file, empty.
        1 = File {},
        /// A folder.
        2 = Folder {},
        /// A symbolic link.
        3 = Symlink {
            /// Its text.
            target: Target<'a>,
        },
        /// A named pipe.
        4 = Fifo {},
        /// A socket.
        5 = Socket {},
    }
}

union! {
    /// What a program changed. The server applies it with the grant's
    /// authority: the holder has decided that the program may.
    ///
    /// `keep`: the change takes the last name of a file that is open, which
    /// the server keeps under this name until [`Change::Drop`] or the file's
    /// last close.
    Change<'a> {
        /// Data written.
        1 = Write {
            /// The file.
            file: Object<'a>,
            /// Where.
            offset: u64,
            /// The bytes.
            data: Data<'a>,
        },
        /// Attributes set.
        2 = Setattr {
            /// The object.
            object: Object<'a>,
            /// What was set.
            set: SetAttr,
        },
        /// A name moved, over whatever had the new one.
        3 = Rename {
            /// The folder that had it.
            from: Object<'a>,
            /// The name it had.
            old: Name<'a>,
            /// The folder that has it.
            to: Object<'a>,
            /// The name it has.
            new: Name<'a>,
            /// What had the new name, if it stays open.
            keep: Option<Made>,
        },
        /// Another name for an object.
        4 = Link {
            /// The object.
            object: Object<'a>,
            /// The folder.
            parent: Object<'a>,
            /// The name.
            name: Name<'a>,
        },
        /// A name removed.
        5 = Remove {
            /// The folder.
            parent: Object<'a>,
            /// The name.
            name: Name<'a>,
            /// It named a directory.
            directory: bool,
            /// The object, if it stays open.
            keep: Option<Made>,
        },
        /// An object made. It has its name only once it is whole.
        6 = Create {
            /// The folder.
            parent: Object<'a>,
            /// The name.
            name: Name<'a>,
            /// What later changes call it.
            id: Made,
            /// What it is.
            new: New<'a>,
            /// Permission bits.
            mode: u32,
            /// Owner.
            uid: u32,
            /// Group.
            gid: u32,
        },
        /// A kept file was closed: it goes.
        7 = Drop {
            /// The name it was kept under.
            id: Made,
        },
        /// An entry the holder gave up: it takes its position and changes
        /// nothing.
        8 = Skipped {},
    }
}

impl Change<'_> {
    /// Whether the server keeps a file for it: one deleted while open. The
    /// holder counts these against what a GRANT says the server has room for.
    pub fn keeps(&self) -> bool {
        matches!(
            self,
            Self::Rename { keep: Some(_), .. } | Self::Remove { keep: Some(_), .. }
        )
    }

    /// What the change takes of the volume. The holder counts it and the
    /// The bytes of the names this change holds, a symlink's target among
    /// them.
    pub fn name_bytes(&self) -> u64 {
        let length = match *self {
            Self::Create { name, new, .. } => {
                name.0.len()
                    + match new {
                        New::Symlink { target } => target.0.len(),
                        New::File {} | New::Folder {} | New::Fifo {} | New::Socket {} => 0,
                    }
            }
            Self::Rename { old, new, .. } => old.0.len() + new.0.len(),
            Self::Link { name, .. } | Self::Remove { name, .. } => name.0.len(),
            Self::Write { .. } | Self::Setattr { .. } | Self::Drop { .. } | Self::Skipped {} => 0,
        };
        u64::try_from(length).unwrap_or(u64::MAX)
    }

    /// What this change counts against a holder's cap of bytes: the data it
    /// writes, or its names [`NAME_WEIGHT`] times over, so that the names of a
    /// whole log stay within the cap divided by that.
    pub fn logged_bytes(&self) -> u64 {
        match *self {
            Self::Write { data, .. } => u64::try_from(data.0.len()).unwrap_or(u64::MAX),
            _ => self.name_bytes().saturating_mul(NAME_WEIGHT),
        }
    }

    /// server takes it, both with this, so the two cannot differ.
    pub fn takes(&self) -> Takes {
        match *self {
            Self::Write { offset, data, .. } => Takes::Write {
                offset,
                len: u64::try_from(data.0.len()).unwrap_or(u64::MAX),
            },
            Self::Create { new, .. } => match new {
                New::File {} | New::Fifo {} | New::Socket {} => Takes::File,
                New::Folder {} => Takes::Folder,
                New::Symlink { .. } => Takes::Symlink,
            },
            Self::Rename { .. } | Self::Link { .. } => Takes::Name,
            Self::Remove { keep: Some(_), .. } => Takes::Name,
            Self::Remove { keep: None, .. }
            | Self::Setattr { .. }
            | Self::Drop { .. }
            | Self::Skipped {} => Takes::Nothing,
        }
    }
}

record! {
    /// What a name should show: the object `id`, made as `new`.
    #[derive(Copy)]
    Expected<'a> {
        /// The id the holder made it under.
        id: Made,
        /// What it was made as, a link's text included.
        new: New<'a>,
    }
}

union! {
    /// What the server does with one change of an APPLY, as the holder decided
    /// it from its own log (`glidenfs_kernels::ownership::redo`).
    Redo<'a> {
        /// Run it.
        0 = Run {},
        /// It took effect before the crash: take its position and change
        /// nothing, but count its room as if it ran.
        1 = Skip {},
        /// It may have: look, and run it only if it did not.
        2 = Check {
            /// What a rename's old name, or a removed name, should show where
            /// the log made it. None: anything there is ours.
            from: Option<Expected<'a>>,
            /// The same for the name a rename takes over.
            to: Option<Expected<'a>>,
        },
        /// Run it again unless its object has been removed since.
        3 = IfThere {
            /// The log removed its object later.
            gone: bool,
        },
    }
}

union! {
    /// Where an object of a FIND may be.
    Place<'a> {
        /// Under a name in a folder the holder has the handle of.
        0 = In {
            /// The folder.
            folder: Handle<'a>,
            /// The name.
            name: Name<'a>,
        },
        /// Under a name in the folder an earlier item of the page finds.
        1 = Under {
            /// That item's index.
            item: u32,
            /// The name.
            name: Name<'a>,
        },
        /// The name the log keeps a deleted file under.
        2 = Kept {
            /// Its id.
            keep: Made,
        },
    }
}

record! {
    /// One object a FIND looks for.
    Sought<'a> {
        /// The id the holder made it under.
        id: Made,
        /// What it was made as: how it is told from another.
        new: New<'a>,
        /// Where it may be, newest first.
        places: List<Place<'a>, PLACES>,
        /// Handles it may have: those the holder had for it before.
        handles: List<Handle<'a>, CANDIDATES>,
    }
}
