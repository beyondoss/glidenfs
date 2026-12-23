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
    used < ceiling && (used < floor || shared > 0)
}

/// The shared remainder after a tenant using `used` was granted one more:
/// a unit above the floor comes out of it, a unit below the floor does not
/// (the floor was reserved when the pool started).
pub fn shared_after_acquire(used: usize, floor: usize, shared: usize) -> (s: usize)
    requires used < floor || shared > 0,
    ensures s == if used >= floor { (shared - 1) as usize } else { shared },
{
    if used >= floor { shared - 1 } else { shared }
}

/// The shared remainder after a tenant using `used` released one: the unit
/// returns to it exactly when it was above the floor.
pub fn shared_after_release(used: usize, floor: usize, shared: usize) -> (s: usize)
    requires 1 <= used, shared < usize::MAX,
    ensures s == if used > floor { (shared + 1) as usize } else { shared },
{
    if used > floor { shared + 1 } else { shared }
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

/// The fore slots every session is left room for (§18.36.3 lets the server
/// grant fewer than asked, never more).
pub const ASSURED_SLOTS: u32 = 16;

/// What a session of `slots` fore slots is charged: `session` bytes and
/// `slot` bytes for each.
pub open spec fn charge(slots: u32, session: u64, slot: u64) -> int {
    session + slots * slot
}

/// The fore slots to grant a session that asks for `asked`, with `free` bytes
/// of reply cache left and `others` sessions still to leave room for.
pub fn grant_slots(asked: u32, free: u64, others: u64, session: u64, slot: u64) -> (slots: u32)
    requires
        asked <= 64,
        others <= 0x10_0000,
        session <= 0x10_0000,
        slot <= 0x10_0000,
    ensures
        slots == asked || slots == ASSURED_SLOTS,
        slots <= asked,
        // Never fewer than the assured number, of what is asked for.
        slots >= ASSURED_SLOTS || slots == asked,
        // Liveness: while every other session and this one fit at the assured
        // size, they still do after the grant, so none is refused for the
        // slots another was given.
        free >= (others + 1) * charge(ASSURED_SLOTS, session, slot)
            ==> free - charge(slots, session, slot)
                >= others * charge(ASSURED_SLOTS, session, slot),
{
    if asked <= ASSURED_SLOTS {
        proof {
            assert(asked * slot <= 16 * slot) by (nonlinear_arith)
                requires asked <= 16;
            assert((others + 1) * (session + 16 * slot)
                == others * (session + 16 * slot) + (session + 16 * slot)) by (nonlinear_arith);
        }
        return asked;
    }
    assert(16 * slot <= 0x100_0000) by (nonlinear_arith)
        requires slot <= 0x10_0000;
    let assured = session + 16 * slot;
    assert(others * assured <= 0x10_0000 * 0x110_0000) by (nonlinear_arith)
        requires others <= 0x10_0000, assured <= 0x110_0000;
    assert(asked * slot <= 64 * 0x10_0000) by (nonlinear_arith)
        requires asked <= 64, slot <= 0x10_0000;
    proof {
        assert((others + 1) * assured == others * assured + assured) by (nonlinear_arith);
    }
    if others * assured + session + asked as u64 * slot <= free {
        asked
    } else {
        ASSURED_SLOTS
    }
}

} // verus!
