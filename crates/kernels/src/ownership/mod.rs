//! Who owns a file or folder, and what its holder may answer without asking.
//!
//! [`server::step`] is the server's side and [`holder::step`] the holder's.
//! Neither does I/O or reads a clock. A holder may run on the host or inside
//! the sandbox; nothing here knows which. The model in
//! `tests/ownership_model` runs these two functions.
//!
//! A node is named by its chain from the export root. A grant on a node
//! covers every node whose chain starts with it.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

pub mod holder;
pub mod redo;
pub mod server;

verus! {

/// The chain of a file or folder from the export root, itself last.
pub type Node = Vec<u64>;

/// How long a grant holds without renewal: the NFS lease (RFC 8881 8.3).
pub const LEASE_MS: u64 = 90_000;
/// How long a node stays ungranted after someone else had to wait for it.
pub const COOL_MS: u64 = 30_000;
/// Unsent changes a holder may keep before writers wait (measured: 50,000
/// take over 2 s to give back).
pub const CAP_ENTRIES: u64 = 20_000;
/// The same limit in bytes.
pub const CAP_BYTES: u64 = 200 * 1024 * 1024;

/// `a`'s chain starts `b`'s: a grant on `a` covers `b`.
pub open spec fn covers(a: Seq<u64>, b: Seq<u64>) -> bool {
    a.len() <= b.len() && forall|i: int| 0 <= i < a.len() ==> #[trigger] a[i] == b[i]
}

/// One is at or below the other.
pub open spec fn overlapping(a: Seq<u64>, b: Seq<u64>) -> bool {
    covers(a, b) || covers(b, a)
}

/// Whether a grant on `a` covers `b`.
pub fn is_covered(a: &Node, b: &Node) -> (result: bool)
    ensures
        result == covers(a@, b@),
{
    if a.len() > b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len() <= b.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] a@[k] == b@[k],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether two grants could not both be held.
pub fn overlaps(a: &Node, b: &Node) -> (result: bool)
    ensures
        result == overlapping(a@, b@),
{
    is_covered(a, b) || is_covered(b, a)
}

}
