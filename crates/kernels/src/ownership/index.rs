//! The walk that indexes a lent folder, and what a change does to the index.
//! Which inodes are listed is the shell's to keep; whether what is listed may
//! rule a grant out ([`parents::answer`](super::parents::answer)) is decided
//! here.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Where the walk of one grant's folder has got.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Walk {
    /// Not begun.
    Fresh,
    /// There are folders still to read.
    Waiting,
    /// A step of the walk is out: one at a time.
    Reading,
    /// The index names every object under the folder.
    Complete,
    /// Given up: the grant is taken back as any other.
    Over,
}

/// What happens to a walk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Walked {
    /// A step is taken out to be read.
    Taken,
    /// The step is back, and no folder is left.
    Ended,
    /// The step is back, and folders are left.
    Left,
    /// The log moved a folder: a walk under way may have passed where it
    /// went.
    FolderMoved,
    /// A name came by a way the log does not see, the index has no room, or
    /// the step failed.
    GivenUp,
}

/// Whether a walk has a step to take.
pub open spec fn wants(walk: Walk) -> bool {
    walk is Fresh || walk is Waiting
}

/// Whether a walk has a step to take.
pub fn wants_step(walk: Walk) -> (result: bool)
    ensures
        result == wants(walk),
{
    matches!(walk, Walk::Fresh | Walk::Waiting)
}

/// Where the walk is after `what`. A step read for a walk that is not out any
/// more is nothing. `changing`: a change of the log is giving a name under the
/// grant a new place, and has not yet listed it; the walk may have read the
/// old place before and the new one too early, so it does not end.
pub fn walk(at: Walk, what: Walked, changing: bool) -> (result: Walk)
    ensures
        // Only the last step of an unbroken walk makes an index whole.
        result is Complete ==> at is Complete || at is Reading && what is Ended && !changing,
        // Given up for good.
        at is Over ==> result is Over,
        what is GivenUp ==> result is Over,
        what is FolderMoved && (at is Waiting || at is Reading) ==> result is Over,
{
    match what {
        Walked::Taken => if wants_step(at) {
            Walk::Reading
        } else {
            at
        },
        Walked::Ended => if matches!(at, Walk::Reading) {
            if changing {
                // One more step, which finds nothing and ends it.
                Walk::Waiting
            } else {
                Walk::Complete
            }
        } else {
            at
        },
        Walked::Left => if matches!(at, Walk::Reading) {
            Walk::Waiting
        } else {
            at
        },
        Walked::FolderMoved => if matches!(at, Walk::Waiting | Walk::Reading) {
            Walk::Over
        } else {
            at
        },
        Walked::GivenUp => Walk::Over,
    }
}

/// Whether a name that goes was the object's last, so that it leaves the index.
/// `kept`: it moves to a hidden name for the opens. A folder has one name.
pub fn last_name(kept: bool, directory: bool, links: u64) -> (result: bool)
    ensures
        result == (!kept && (directory || links == 1)),
{
    !kept && (directory || links == 1)
}

}
