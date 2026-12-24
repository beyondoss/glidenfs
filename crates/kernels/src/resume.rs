//! Whether a start may serve with the state the last clean stop saved (RFC
//! 8881 §8.4.2). State that does not come back is lost, and lost state takes
//! a grace period; state that is older than something served since would
//! hand out what has since been granted to another.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// What a start does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start {
    /// Serve with the saved state: no grace period.
    Load,
    /// Serve with none of it, after a grace period.
    Grace,
}

/// The saved state is the file the last stop wrote (`token`: the launcher
/// held its hash outside the volume), no instance started since it was
/// written, which would have raised the epoch, and the export acts for its
/// callers as it did.
pub open spec fn current(token: bool, saved_epoch: u64, this_epoch: u64, same_policy: bool) -> bool {
    token && this_epoch == saved_epoch + 1 && same_policy
}

/// Load exactly when the saved state is current. Both directions: nothing
/// else is loaded, and a current file is never refused.
pub fn admit(token: bool, saved_epoch: u64, this_epoch: u64, same_policy: bool) -> (r: Start)
    ensures r == Start::Load <==> current(token, saved_epoch, this_epoch, same_policy),
{
    let next = match saved_epoch.checked_add(1) {
        Some(next) => next == this_epoch,
        None => false,
    };
    if token && next && same_policy {
        Start::Load
    } else {
        Start::Grace
    }
}

} // verus!
