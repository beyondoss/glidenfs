//! Which callback credential the server may use (RFC 8881 §§2.10.8.2, 18.33.3, 18.36.3).
//!
//! The client offers a list of flavor/principal combinations. The server may
//! use any one of them and no other.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// One alternative in `csa_sec_parms` or `bca_sec_parms`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Offered {
    AuthNone,
    AuthSys,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    /// Use this alternative.
    Pick(usize),
    /// Nothing offered is acceptable here. The session has no callback path.
    NoUsable,
}

/// Choose the first acceptable alternative.
// Verus specifies `len`, not `is_empty`.
#[allow(clippy::len_zero)]
pub fn choose(offers: &[Offered]) -> (choice: Choice)
    ensures
        // The pick is the first offered.
        choice is Pick ==> choice->Pick_0 == 0 && offers.len() > 0,
        // Completeness: an offered alternative is never refused.
        choice is NoUsable <==> offers.len() == 0,
{
    if offers.len() == 0 {
        Choice::NoUsable
    } else {
        Choice::Pick(0)
    }
}

} // verus!
