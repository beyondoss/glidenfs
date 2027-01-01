//! What a client does with an open the server would not let it reclaim (RFC
//! 8881 §§8.4.2.1, 8.4.3, 15.1.9): the server ended the client that had it,
//! or no longer counts this one among those that may reclaim. A reclaim says
//! "I still hold this"; an ordinary OPEN asks for it anew, and claims
//! nothing. So an open with no lock is opened again, and one with a lock is
//! lost: another may have been given the range since, and the program must
//! not go on as if it held it.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use crate::status::{NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT};
use vstd::prelude::*;

verus! {

/// What becomes of the open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    /// Open it again by its filehandle, as a new open, before its next use.
    Reopen,
    /// Every call through it fails from here on.
    Lost,
}

/// The server said that the reclaim itself is not to be had, not that the
/// file or the caller is at fault.
pub open spec fn gone(status: u32) -> bool {
    status == NO_GRACE || status == RECLAIM_BAD || status == RECLAIM_CONFLICT
}

/// The CLAIM_PREVIOUS OPEN of an open was answered `status`, which is not OK.
/// `locked`: the program holds a byte range under it.
pub fn reclaim_refused(status: u32, locked: bool) -> (r: Refused)
    ensures
        r == Refused::Reopen <==> !locked && gone(status),
{
    if !locked && (status == NO_GRACE || status == RECLAIM_BAD || status == RECLAIM_CONFLICT) {
        Refused::Reopen
    } else {
        Refused::Lost
    }
}

/// What becomes of the open when one call of its reclaim was refused. Once the
/// OPEN was taken back (`at_open` false: a LOCK under it was refused) there is
/// no opening it again: the program holds a range it may no longer have.
pub fn refused_at(status: u32, at_open: bool, locked: bool) -> (r: Refused)
    ensures
        r == Refused::Reopen <==> at_open && !locked && gone(status),
{
    if at_open {
        reclaim_refused(status, locked)
    } else {
        Refused::Lost
    }
}

} // verus!
