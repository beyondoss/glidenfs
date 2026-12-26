//! The ranking of the line: a waiting owner is served.
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::{Turns, less};
#[cfg(verus_keep_ghost)]
use crate::ownership::Principal;

verus! {

/// How many steps of `frees` freed a slot.
pub open spec fn freed(frees: Seq<bool>) -> int
    decreases frees.len(),
{
    if frees.len() == 0 {
        0
    } else {
        freed(frees.drop_last()) + (if frees.last() { 1int } else { 0int })
    }
}

/// Liveness. Take any run of [`Turns::claim`], [`Turns::work`],
/// [`Turns::release`] and [`Turns::retain`] over which `principal`, `k`th in line at its start, asks
/// within every lease and is neither released nor forgotten. Each step then
/// keeps it in line no further off, and one nearer where a holder was released
/// (`frees[i]`): those three say so in their `ensures`. After `k + 1` releases
/// it is owed nothing, so its next ask is served ([`Turns::claim`]).
///
/// [`Turns::work`] and [`Turns::renew`] move nobody and free nothing: their
/// `ensures` keep the line and the number held. Fairness axioms: the waiting
/// owner asks at least once a lease, and holders are released: the server's tick
/// releases every one [`Turns::stale`] names, the server's work on the others
/// ends, and a holder is renewed only finitely often.
pub proof fn line_moves(states: Seq<Turns>, frees: Seq<bool>, principal: Principal, k: int)
    requires
        states.len() == frees.len() + 1,
        states[0].inv(),
        states[0].waits(principal, k),
        forall|i: int, j: int|
            0 <= i < frees.len() && #[trigger] states[i].waits(principal, j) ==> states[i
                + 1].closes(principal, less(states[i].owed(j), frees[i])),
    ensures
        states.last().closes(
            principal,
            if states[0].owed(k) > freed(frees) { states[0].owed(k) - freed(frees) } else { 0 },
        ),
        freed(frees) >= k + 1 ==> states.last().closes(principal, 0),
    decreases frees.len(),
{
    if frees.len() == 0 {
        assert(states.last() == states[0]);
    } else {
        let n = frees.len() - 1;
        let shorter = states.drop_last();
        let fewer = frees.drop_last();
        assert forall|i: int, j: int|
            0 <= i < fewer.len() && #[trigger] shorter[i].waits(principal, j) implies shorter[i
            + 1].closes(principal, less(shorter[i].owed(j), fewer[i])) by {
            assert(shorter[i] == states[i] && shorter[i + 1] == states[i + 1]);
            assert(states[i].waits(principal, j));
        }
        assert(shorter[0] == states[0]);
        line_moves(shorter, fewer, principal, k);
        assert(shorter.last() == states[n]);
        let most = if states[0].owed(k) > freed(fewer) {
            states[0].owed(k) - freed(fewer)
        } else {
            0
        };
        let j = choose|j: int| #[trigger] states[n].waits(principal, j) && states[n].owed(j) <= most;
        assert(states[n + 1].closes(principal, less(states[n].owed(j), frees[n])));
        assert(states.last() == states[n + 1]);
    }
}

} // verus!
