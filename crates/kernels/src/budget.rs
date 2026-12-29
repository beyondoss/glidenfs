//! One rule for every machine-wide pool the volumes of the server share: no
//! volume has a share of its own, each has a ceiling, and the last units of
//! the pool, its reserve, go only to a volume that holds nothing. A request
//! beyond either is refused, never queued.
//!
//! A pool of `total` units has `free` of them unheld. The caller keeps that
//! count and each volume's `held`.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Whether a holder of `held` units is granted one more.
pub open spec fn grants(held: nat, ceiling: nat, free: nat, reserve: nat) -> bool {
    held < ceiling && free > 0 && (held == 0 || free > reserve)
}

/// Grant one more unit to a volume holding `held`.
pub fn acquire(held: usize, ceiling: usize, free: usize, reserve: usize) -> (grant: bool)
    ensures
        grant == grants(held as nat, ceiling as nat, free as nat, reserve as nat),
        // Never past the ceiling, never past the pool.
        held >= ceiling ==> !grant,
        free == 0 ==> !grant,
        // Liveness: a volume that holds nothing is served while one unit is
        // left, whatever the others hold.
        (held == 0 && ceiling > 0 && free > 0) ==> grant,
        // A volume that holds something leaves the reserve to the others.
        (held > 0 && grant) ==> free - 1 >= reserve,
{
    held < ceiling && free > 0 && (held == 0 || free > reserve)
}

/// Liveness of the refusal: it lasts only while the pool is short. Once the
/// other volumes have given back enough to leave more than the reserve, any
/// volume below its ceiling is granted.
pub proof fn a_refusal_ends_when_units_return(held: nat, ceiling: nat, free: nat, reserve: nat)
    requires held < ceiling, free > reserve,
    ensures grants(held, ceiling, free, reserve),
{
}

/// A unit given back goes to a volume that holds nothing, at once.
pub proof fn a_returned_unit_serves_a_holder_of_nothing(ceiling: nat, free: nat, reserve: nat)
    requires 0 < ceiling,
    ensures grants(0, ceiling, free + 1, reserve),
{
}

/// What a volume holds of a machine pool after it asks for `want`, holding
/// `held`, with `free` units of the pool unheld. A volume's `floor` is
/// reserved for it from `ADD` (its first lease), and above the floor it draws
/// on what is free. All or nothing: what the pool cannot give leaves it where
/// it was.
pub open spec fn target(want: nat, floor: nat, ceiling: nat) -> nat {
    if want <= floor { floor } else if want <= ceiling { want } else { ceiling }
}

pub fn lease(held: usize, want: usize, floor: usize, ceiling: usize, free: usize) -> (now: usize)
    requires floor <= ceiling,
    ensures
        // Never more than the pool has left.
        now <= held || now - held <= free,
        // Never past the ceiling.
        now <= held || now <= ceiling,
        // Granted, or left as it was: what is in use is never taken.
        now == target(want as nat, floor as nat, ceiling as nat) || now == held,
        // Liveness: what the pool can give is given.
        target(want as nat, floor as nat, ceiling as nat) <= held + free
            ==> now == target(want as nat, floor as nat, ceiling as nat),
        // Liveness: a volume that has its floor is never refused within it,
        // whatever every other volume holds.
        (held >= floor && want <= floor) ==> now == floor,
        // Giving back never fails.
        (want <= held && floor <= held && held <= ceiling) ==> now <= held && now >= want,
{
    let asked = if want <= floor { floor } else if want <= ceiling { want } else { ceiling };
    if asked <= held || asked - held <= free { asked } else { held }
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
