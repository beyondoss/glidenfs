//! One change a holder made, as it sends it and as it keeps it on its disk.
use crate::{
    attr::Time,
    codec::{Data, Handle, Name, record, union},
};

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

union! {
    /// What a program changed. The server applies it with the grant's
    /// authority: the holder has decided that the program may.
    Change<'a> {
        /// Data written.
        1 = Write {
            /// The file.
            file: Handle<'a>,
            /// Where.
            offset: u64,
            /// The bytes.
            data: Data<'a>,
        },
        /// Attributes set.
        2 = Setattr {
            /// The object.
            object: Handle<'a>,
            /// What was set.
            set: SetAttr,
        },
        /// A name moved, over whatever had the new one.
        3 = Rename {
            /// The folder that had it.
            from: Handle<'a>,
            /// The name it had.
            old: Name<'a>,
            /// The folder that has it.
            to: Handle<'a>,
            /// The name it has.
            new: Name<'a>,
        },
        /// Another name for an object.
        4 = Link {
            /// The object.
            object: Handle<'a>,
            /// The folder.
            parent: Handle<'a>,
            /// The name.
            name: Name<'a>,
        },
        /// A name removed.
        5 = Remove {
            /// The folder.
            parent: Handle<'a>,
            /// The name.
            name: Name<'a>,
            /// It named a directory.
            directory: bool,
        },
    }
}
