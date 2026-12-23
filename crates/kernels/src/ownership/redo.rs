//! What a server does with a holder's entry after it restarted.
//!
//! There is no transaction over applying an entry and recording that it was
//! applied. After each entry that changes names the server writes a mark, one
//! metadata operation. The caller's assumption about its file system: metadata
//! operations survive a crash in the order they were made, so what survives is
//! every name change up to the mark and at most the next one. A granted folder
//! has one writer, so whether that next one already took effect can be read
//! from the folder.
//!
//! The server resends nothing itself: it starts again from the holder's
//! durable position ([`server`](super::server)), and this says what each entry
//! it is then handed does.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// What an entry changes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Class {
    /// A name: create, remove, rename or link.
    Names,
    /// What an object holds or says about itself.
    Data,
}

/// What to do with one entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Redo {
    Run,
    /// It took effect before the crash.
    Skip,
    /// It may have: look, and run it only if it did not.
    Check,
    /// Run it again unless its object has been removed since.
    RunIfThere,
}

/// One holder's replay.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Replay {
    /// The server did not restart, or what it may have done is all behind.
    Over,
    /// Restarted, and the last mark found is for entry `mark`.
    From { mark: u64 },
}

/// Decide the entry at `seq`. Entries arrive in order, one position at a time.
pub fn step(replay: Replay, class: Class, seq: u64) -> (result: (Replay, Redo))
    ensures
        replay is Over ==> result == (Replay::Over, Redo::Run),
        // Data is written again: the same writes in the same order end the
        // same.
        replay is From && class is Data ==> result == (replay, Redo::RunIfThere),
        // A name change the mark covers is never made twice.
        replay matches Replay::From { mark } ==> (class is Names && seq <= mark ==> result == (
            replay,
            Redo::Skip,
        )),
        // Only the first one past the mark may already have been made.
        replay matches Replay::From { mark } ==> (class is Names && seq > mark ==> result == (
            Replay::Over,
            Redo::Check,
        )),
{
    match replay {
        Replay::Over => (Replay::Over, Redo::Run),
        Replay::From { mark } => match class {
            Class::Data => (replay, Redo::RunIfThere),
            Class::Names => if seq <= mark {
                (replay, Redo::Skip)
            } else {
                (Replay::Over, Redo::Check)
            },
        },
    }
}

}
