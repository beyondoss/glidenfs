//! What an export may take from the host: connections by source port, and a
//! range of host ids (design: real file owners, sections 4.2 and 4.4).
//!
//! The server calls [`range_free`] once, before it maps its ids, and
//! [`port_admission`] for each connection.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants).
#![allow(clippy::indexing_slicing)]
use crate::admission::Flavor;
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
/// process on the peer wrote it.
pub fn port_admission(policy: PortPolicy, _flavor: Flavor, port: u16) -> (admitted: bool)
    ensures admitted == (policy is Any || port < PRIVILEGED_PORTS),
{
    let privileged = port < PRIVILEGED_PORTS;
    matches!(policy, PortPolicy::Any) || privileged
}

/// Host ids `base .. base + len` that are the host's: a user or group, or an
/// `/etc/subuid` or `/etc/subgid` entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostIds {
    /// First id.
    pub base: u32,
    /// How many.
    pub len: u32,
}

/// Whether two ranges share an id.
pub open spec fn overlaps(a: int, a_len: int, b: int, b_len: int) -> bool {
    a_len > 0 && b_len > 0 && a < b + b_len && b < a + a_len
}

/// The server's ids are `count` for its volumes' and one for its private
/// files. Host id 0 is never one of them, nor `u32::MAX`.
pub open spec fn valid_range(base: u32, count: u32) -> bool {
    base > 0 && count > 0 && base + count < u32::MAX
}

/// Whether the server may take host ids `base ..= base + count`: granted
/// exactly when the range is valid and the host holds none of it.
pub fn range_free(host: &[HostIds], base: u32, count: u32) -> (granted: bool)
    ensures
        granted <==> valid_range(base, count) && forall|i: int| 0 <= i < host@.len()
            ==> !overlaps((#[trigger] host@[i]).base as int, host@[i].len as int, base as int,
                count + 1),
{
    if base == 0 || count == 0 || base as u64 + count as u64 >= u32::MAX as u64 {
        return false;
    }
    let end = base as u64 + count as u64 + 1;
    let mut i = 0;
    while i < host.len()
        invariant
            i <= host.len(),
            valid_range(base, count),
            end == base + count + 1,
            forall|j: int| 0 <= j < i ==> !overlaps((#[trigger] host@[j]).base as int,
                host@[j].len as int, base as int, count + 1),
        decreases host.len() - i,
    {
        let held = host[i];
        if held.len > 0 && (held.base as u64) < end
            && (base as u64) < held.base as u64 + held.len as u64
        {
            return false;
        }
        i += 1;
    }
    true
}

} // verus!
