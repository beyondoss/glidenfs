//! What an export may take from the host: connections by source port, and a
//! range of host ids (design: real file owners, sections 4.2 and 4.4).
//!
//! Nothing calls these yet. Step 9's preparation program will call
//! [`range_claim`], holding one lock over the claim files from reading them to
//! writing its own; step 10 calls [`port_admission`].
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants).
#![allow(clippy::indexing_slicing)]
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Ports below this need privilege to bind on Linux.
pub const PRIVILEGED_PORTS: u16 = 1024;

/// Which source ports an export accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortPolicy {
    /// Below [`PRIVILEGED_PORTS`] only. The default.
    Privileged,
    /// Switched off for this export.
    Any,
}

/// Whether a connection from `port` is admitted.
pub fn port_admission(policy: PortPolicy, port: u16) -> (admitted: bool)
    ensures admitted == (policy is Any || port < PRIVILEGED_PORTS),
{
    #[cfg(feature = "mut_port_boundary")]
    let privileged = port <= PRIVILEGED_PORTS;
    #[cfg(not(feature = "mut_port_boundary"))]
    let privileged = port < PRIVILEGED_PORTS;
    matches!(policy, PortPolicy::Any) || privileged
}

/// Who holds a range of host ids.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Holder {
    /// A user or group of the host, or an `/etc/subuid` or `/etc/subgid` entry.
    Host,
    /// The export whose ROOT is this path.
    Export(Vec<u8>),
}

/// Host ids `base .. base + len` already taken.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    /// First id.
    pub base: u32,
    /// How many.
    pub len: u32,
    /// Who has them.
    pub holder: Holder,
}

/// Whether two ranges share an id.
pub open spec fn overlaps(a: int, a_len: int, b: int, b_len: int) -> bool {
    a_len > 0 && b_len > 0 && a < b + b_len && b < a + a_len
}

/// This export's own claim at this base, which a restart replaces.
pub open spec fn own(claim: Claim, root: Seq<u8>, base: u32) -> bool {
    claim.holder matches Holder::Export(holder) && holder@ == root && claim.base == base
}

/// An export takes `window + 1` host ids: its window, and one for its private
/// files. Host id 0 is never one of them, nor `u32::MAX`.
pub open spec fn valid_range(base: u32, window: u32) -> bool {
    base > 0 && window > 0 && base + window < u32::MAX
}

fn same_root(a: &[u8], b: &[u8]) -> (r: bool)
    ensures r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// Whether the export at `root` may claim host ids `base ..= base + window`.
/// Granted exactly when the range is valid and no claim but its own at this
/// base shares an id with it: so claims that did not overlap still do not, and
/// a free range is granted.
pub fn range_claim(claims: &[Claim], root: &[u8], base: u32, window: u32) -> (granted: bool)
    ensures
        granted <==> valid_range(base, window) && forall|i: int| 0 <= i < claims@.len()
            && !own(#[trigger] claims@[i], root@, base)
            ==> !overlaps(claims@[i].base as int, claims@[i].len as int, base as int, window + 1),
{
    if base == 0 || window == 0 || base as u64 + window as u64 >= u32::MAX as u64 {
        return false;
    }
    let end = base as u64 + window as u64 + 1;
    let mut i = 0;
    while i < claims.len()
        invariant
            i <= claims.len(),
            valid_range(base, window),
            end == base + window + 1,
            forall|j: int| 0 <= j < i && !own(#[trigger] claims@[j], root@, base)
                ==> !overlaps(claims@[j].base as int, claims@[j].len as int, base as int, window + 1),
        decreases claims.len() - i,
    {
        let claim = &claims[i];
        let mine = match &claim.holder {
            Holder::Export(holder) => claim.base == base && same_root(holder.as_slice(), root),
            Holder::Host => false,
        };
        #[cfg(feature = "mut_claims_overlap")]
        let shared = claim.base == base;
        #[cfg(not(feature = "mut_claims_overlap"))]
        let shared = claim.len > 0 && (claim.base as u64) < end
            && (base as u64) < claim.base as u64 + claim.len as u64;
        if !mine && shared {
            assert(!own(claims@[i as int], root@, base));
            return false;
        }
        i += 1;
    }
    true
}

} // verus!
