//! Which folder a file is in, as far as the server remembers.
//!
//! Only a file with one name is remembered; a link, or a remove or rename of a
//! file with more names, makes it not known. Not known is the empty chain,
//! which may be in any folder: all that others were lent is taken back.
//!
//! Whether an owner's own change of a file's data may run under a grant is
//! another question ([`reach`]): a file with two names is in no one folder for
//! others, and still the holder's to write where it reached it.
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

/// Where a request that is still running counts as being, for a grant: where
/// its chain said, if nothing was forgotten from `read_at`, when the chain was
/// about to be read, to `now`. Otherwise a rename may have taken what it has its
/// hands on anywhere: the empty chain, over which nothing is lent.
pub fn running_at(chain: Node, read_at: u64, now: u64) -> (result: Node)
    ensures
        read_at == now ==> result@ == chain@,
        read_at != now ==> result@.len() == 0,
{
    if read_at == now {
        chain
    } else {
        Vec::new()
    }
}

/// What becomes of an owner's change of a file.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Reach {
    /// The change may run.
    Run,
    /// The holder looks the file up by name under its grant and sends again.
    Look,
    /// Refused: it is in a folder that was not lent.
    Refuse,
}

/// `links`: the file's names. `known`: whether the one folder remembered for
/// it lies under what was lent. `seen`: whether the owner itself reached it in
/// a folder under this grant. Only a file with one name is in one folder, so
/// only for such a file does `known` say anything.
pub fn reach(links: u64, known: Option<bool>, seen: bool) -> (result: Reach)
    ensures
        result is Run <==> (links == 1 && known == Some(true)) || (!(links == 1 && known is Some)
            && seen),
        result is Refuse <==> links == 1 && known == Some(false),
{
    match known {
        Some(covered) if links == 1 => if covered {
            Reach::Run
        } else {
            Reach::Refuse
        },
        _ => if seen {
            Reach::Run
        } else {
            Reach::Look
        },
    }
}

}
