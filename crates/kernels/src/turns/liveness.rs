//! The ranking of the line: a waiting owner is served.
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::{HOLD_LEASES, Turns, keeps_waits, less};
#[cfg(verus_keep_ghost)]
use crate::ownership::{Millis, OwnerId, Principal};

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
/// ends. Renewing needs no axiom: [`a_renewed_holder_is_taken_back`].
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

/// What bounds a holder, renewed or not: once [`HOLD_LEASES`] have passed
/// since its first renewal, the tick names it, unless the server is at work on
/// it. No call keeps that away: [`Turns::renew`] and [`Turns::work`] keep the
/// first renewal's time (`restamped`), and past it `claim` and `work` say no,
/// so that the work going on then is the last.
pub proof fn a_renewed_holder_is_taken_back(turns: Turns, i: int, now: Millis, lease: Millis)
    requires
        0 <= i < turns.held_seq().len(),
        !turns.held_seq()[i].working,
        turns.held_seq()[i].since matches Some(since) && now.0 >= since.0 && now.0 - since.0
            >= HOLD_LEASES * lease.0,
    ensures
        turns.overdue(turns.held_seq()[i].owner, now, lease),
{
}

/// What bounds forgiveness: take any run of calls of [`Turns`], by any owners.
/// Each keeps every first wait (`keeps_waits`: [`Turns::forgive`] says so, and
/// the others leave the waits alone), so `owner`'s is the one it had, and from
/// [`super::FORGIVEN_LEASES`] after it [`Turns::forgive`] answers no. The clock
/// of its recalled grants then runs
/// ([`crate::ownership::server::overdue::waited_long_enough`]).
pub proof fn first_wait_stays(states: Seq<Turns>, owner: OwnerId, first: Millis)
    requires
        states.len() >= 1,
        states[0].first_waited(owner) == Some(first),
        forall|i: int|
            0 <= i < states.len() - 1 ==> keeps_waits(states[i], #[trigger] states[i + 1]),
    ensures
        states.last().first_waited(owner) == Some(first),
    decreases states.len(),
{
    if states.len() > 1 {
        let shorter = states.drop_last();
        assert forall|i: int| 0 <= i < shorter.len() - 1 implies keeps_waits(
            shorter[i],
            #[trigger] shorter[i + 1],
        ) by {
            assert(shorter[i] == states[i] && shorter[i + 1] == states[i + 1]);
        }
        first_wait_stays(shorter, owner, first);
        let n = states.len() - 2;
        assert(shorter.last() == states[n]);
        assert(keeps_waits(states[n], states[n + 1]));
    }
}

} // verus!
