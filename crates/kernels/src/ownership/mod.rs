//! Who owns a file or folder, and what its holder may answer without asking.
//!
//! [`server::step`] is the server's side; [`holder::call`] answers a program
//! and [`holder::step`] takes a message. None does I/O or reads a clock. A
//! holder may run on the host or inside the sandbox; nothing here knows which.
//! The model in `tests/ownership_model` runs these functions.
//!
//! A node is named by its chain from the export root. A grant on a node
//! covers every node whose chain starts with it.
//!
//! # Left out
//!
//! The one list of what neither the proofs nor the model cover:
//! * file contents, sizes, offsets, partial writes and attributes;
//! * the wire format and authentication: an owner id is taken as proven, and as
//!   one a copy does not get;
//! * the memory and the disk a holder's state is kept in: a worker crash is
//!   between steps, and a guest's disk keeps all of the log or none of it;
//! * replies of the old boot reaching the new one (its connection is gone);
//! * whether applying a change and recording its position are atomic (see
//!   [`redo`]);
//! * the server's lease itself (State's), and clocks running at different rates
//!   by more than the third of a lease the holder keeps back;
//! * a file with no name left (proved, and not modelled);
//! * performance, other tenants, and more than two holders, one plain client and
//!   the model's few files. Its locks are one lock on one file; only revoking a
//!   lapsed one is the real courtesy kernel.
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

/// Whose grants and log. Typed where it travels beside a grant's number, so
/// the two cannot be swapped.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OwnerId(pub u64);

/// A grant's number.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GrantId(pub u64);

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
