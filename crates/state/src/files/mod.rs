//! Files and directories: the handle table, change values and flush state, and
//! the plans for every operation on them.
//!
//! OPEN, REMOVE and RENAME learn which object they affect only from the disk,
//! so they look with nothing reserved, reserve everything at once, and look
//! again (`namespace`). CREATE and OPEN(create) build the object where no name
//! shows it, then publish it. What a finished effect cannot take back disables
//! the export before anyone is told it succeeded. READ, WRITE, SETATTR and
//! COMMIT work on the current object (`io`).

mod forgotten;
mod handles;
mod io;
mod namespace;

pub(crate) use forgotten::Forgotten;
pub(crate) use handles::Node;
pub use handles::View;
pub(crate) use namespace::Built;

/// Writes against flushes, in the writeback kernel's terms.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct Flush {
    /// Finished writes no flush has taken.
    pub dirty: bool,
    /// Flushes that took writes.
    pub taken: u64,
    /// The change value the running flush covers.
    pub flushing: Option<u64>,
}
