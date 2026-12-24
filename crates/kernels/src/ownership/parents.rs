//! Which folder a file is in, as far as the server remembers.
//!
//! Only a file with one name is remembered; a link, or a remove or rename of a
//! file with more names, makes it not known. Not known is the chain of the
//! volume's root, which overlaps every grant: all that others were lent is
//! taken back.
use alloc::vec::Vec;
use vstd::prelude::*;

use super::Node;

verus! {

/// What an access to a file touches, from its count of names and the folder
/// chain remembered for it.
pub fn touched(links: u64, remembered: Option<Node>) -> (result: Node)
    ensures
        links == 1 && remembered is Some ==> result == remembered->0,
        !(links == 1 && remembered is Some) ==> result@.len() == 0,
{
    match remembered {
        Some(chain) => if links == 1 {
            chain
        } else {
            Vec::new()
        },
        None => Vec::new(),
    }
}

}
