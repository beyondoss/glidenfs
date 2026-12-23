//! What an export may take from the host: connections by source port, and a
//! range of host ids (design: real file owners, sections 4.2 and 4.4).
//!
//! The preparation program calls [`claim_free`] and [`range_claim`], holding
//! one lock over the claim files from reading them to writing its own; the
//! server calls [`port_admission`].
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants).
#![allow(clippy::indexing_slicing)]
use crate::admission::Flavor;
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

/// Whether calls of `flavor` from `port` are admitted. The port vouches only
/// for the uid an AUTH_SYS body claims: a privileged one says a privileged
/// process on the peer wrote it. RPCSEC_GSS proves who calls by itself.
pub fn port_admission(policy: PortPolicy, flavor: Flavor, port: u16) -> (admitted: bool)
    ensures admitted == (policy is Any || flavor is Gss || port < PRIVILEGED_PORTS),
{
    let privileged = port < PRIVILEGED_PORTS;
    matches!(policy, PortPolicy::Any) || matches!(flavor, Flavor::Gss) || privileged
}

/// Who holds a range of host ids.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Holder {
    /// A user or group of the host, or an `/etc/subuid` or `/etc/subgid` entry.
    Host,
    /// An export's claim.
    Export {
        /// Its ROOT.
        root: Vec<u8>,
        /// The cgroup its processes run in.
        cgroup: Vec<u8>,
        /// Somebody holds the lock on the claim: a preparation or a supervisor.
        locked: bool,
        /// The cgroup holds a process.
        populated: bool,
    },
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

/// No process can still use the ids of this claim: nobody who could start one
/// holds its lock, and none it started is left. A host's ids are never free.
pub open spec fn free(claim: Claim) -> bool {
    claim.holder matches Holder::Export { locked, populated, .. } && !locked && !populated
}

/// Whether `claim` may be given up (see [`free`]).
pub fn claim_free(claim: &Claim) -> (r: bool)
    ensures r == free(*claim),
{
    match &claim.holder {
        Holder::Export { locked, populated, .. } => !*locked && !*populated,
        Holder::Host => false,
    }
}

/// This export's own claim, which a restart shares: the same ROOT, the same ids
/// and the same cgroup, so that what is recorded of the old processes stays
/// true.
pub open spec fn own(claim: Claim, root: Seq<u8>, cgroup: Seq<u8>, base: u32, window: u32) -> bool {
    &&& claim.holder matches Holder::Export { root: r, cgroup: c, .. } && r@ == root && c@ == cgroup
    &&& claim.base == base && claim.len == window + 1
}

/// An export takes `window + 1` host ids: its window, and one for its private
/// files. Host id 0 is never one of them, nor `u32::MAX`.
pub open spec fn valid_range(base: u32, window: u32) -> bool {
    base > 0 && window > 0 && base + window < u32::MAX
}

fn same_bytes(a: &[u8], b: &[u8]) -> (r: bool)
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

/// Whether the export at `root`, whose processes run in `cgroup`, may claim
/// host ids `base ..= base + window`. Granted exactly when the range is valid
/// and every claim that shares an id with it is [`free`] or the export's
/// [`own`]: so two claims that are not free never overlap, and a range nobody
/// else can use is granted.
pub fn range_claim(claims: &[Claim], root: &[u8], cgroup: &[u8], base: u32, window: u32) -> (granted: bool)
    ensures
        granted <==> valid_range(base, window) && forall|i: int| 0 <= i < claims@.len()
            && !free(#[trigger] claims@[i]) && !own(claims@[i], root@, cgroup@, base, window)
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
            forall|j: int| 0 <= j < i && !free(#[trigger] claims@[j])
                && !own(claims@[j], root@, cgroup@, base, window)
                ==> !overlaps(claims@[j].base as int, claims@[j].len as int, base as int, window + 1),
        decreases claims.len() - i,
    {
        let claim = &claims[i];
        let mine = match &claim.holder {
            Holder::Export { root: r, cgroup: c, .. } => claim.base == base
                && claim.len == window + 1
                && same_bytes(r.as_slice(), root) && same_bytes(c.as_slice(), cgroup),
            Holder::Host => false,
        };
        let shared = claim.len > 0 && (claim.base as u64) < end
            && (base as u64) < claim.base as u64 + claim.len as u64;
        if !claim_free(claim) && !mine && shared {
            assert(!own(claims@[i as int], root@, cgroup@, base, window));
            return false;
        }
        i += 1;
    }
    true
}

} // verus!
