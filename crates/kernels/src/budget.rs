//! One rule for every process-wide pool shared by exports
//! (verify/isolation-design.md 3.3, M4): reserve a floor per tenant, cap the
//! ceiling, never evict another tenant, refuse (never queue) beyond it.
//!
//! A pool of `total` units has `tenants` tenants, each with `floor` units
//! reserved. What no floor covers is `shared`: `total` minus, for each tenant,
//! the larger of its use and its floor. The caller keeps `shared` as it
//! acquires and releases (acquire above the floor takes one, release above
//! the floor returns one).
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Whether a tenant using `used` units is granted one more.
pub open spec fn grants(used: nat, floor: nat, ceiling: nat, shared: nat) -> bool {
    used < ceiling && (used < floor || shared > 0)
}

/// Grant one more unit to a tenant using `used`, with `floor <= ceiling`.
pub fn acquire(used: usize, floor: usize, ceiling: usize, shared: usize) -> (grant: bool)
    requires floor <= ceiling,
    ensures
        grant == grants(used as nat, floor as nat, ceiling as nat, shared as nat),
        // (a) Non-starvation: below its floor a tenant is granted whatever the
        // others hold, including when nothing is shared.
        used < floor ==> grant,
        // (c) Usage never exceeds the ceiling.
        used >= ceiling ==> !grant,
        // Above the floor only the shared remainder can be taken.
        (used >= floor && shared == 0) ==> !grant,
{
    #[cfg(feature = "mut_budget_ignores_floor")]
    return used < ceiling && shared > 0;
    used < ceiling && (used < floor || shared > 0)
}

/// (b) Whether `tenants` floors fit in `total`. A pool that does not fit
/// refuses to start rather than starve a tenant later.
pub fn floors_fit(tenants: usize, floor: usize, total: usize) -> (fits: bool)
    requires tenants <= 4096, floor <= 4096,
    ensures fits <==> tenants * floor <= total,
{
    proof {
        assert(tenants * floor <= 4096 * 4096) by (nonlinear_arith)
            requires tenants <= 4096, floor <= 4096;
    }
    tenants * floor <= total
}

/// (d) Liveness: a tenant that releases a unit and asks again is granted
/// one, whatever the others did meanwhile. The release returns one to the
/// shared remainder exactly when it was above the floor.
pub proof fn release_then_acquire(used: nat, floor: nat, ceiling: nat, shared: nat)
    requires 1 <= used <= ceiling, floor <= ceiling,
    ensures grants((used - 1) as nat, floor, ceiling, if used > floor { shared + 1 } else { shared }),
{
}

} // verus!
