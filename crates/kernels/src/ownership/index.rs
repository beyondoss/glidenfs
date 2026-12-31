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
/// more is nothing.
pub fn walk(walk: Walk, what: Walked) -> (result: Walk)
    ensures
        // Only the last step of an unbroken walk makes an index whole.
        result is Complete ==> walk is Complete || walk is Reading && what is Ended,
        // Given up for good.
        walk is Over ==> result is Over,
        what is GivenUp ==> result is Over,
        what is FolderMoved && (walk is Waiting || walk is Reading) ==> result is Over,
{
    match what {
        Walked::Taken => if wants_step(walk) {
            Walk::Reading
        } else {
            walk
        },
        Walked::Ended => if matches!(walk, Walk::Reading) {
            Walk::Complete
        } else {
            walk
        },
        Walked::Left => if matches!(walk, Walk::Reading) {
            Walk::Waiting
        } else {
            walk
        },
        Walked::FolderMoved => if matches!(walk, Walk::Waiting | Walk::Reading) {
            Walk::Over
        } else {
            walk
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
