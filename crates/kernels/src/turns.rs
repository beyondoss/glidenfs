//! Whose turn it is where few may hold something at once: the partial NAMES a
//! server keeps after a restart. A slot that comes free goes to whoever has
//! waited longest, so that an owner dropped for not finishing joins at the back
//! and cannot take its slot straight back.
//!
//! One slot and one place in line for each principal. A place is kept for as
//! long as its owner asks again within a lease: one that stops asking cannot
//! hold up those behind it for longer.
//!
//! Under the axiom that a waiting owner asks at least once a lease, it is
//! served: those ahead of it only leave, each served or dropped within two
//! leases of being first. Verus proves [`Turns::inv`], what each call does and
//! the ranking (`line_moves`); the time bound is checked by
//! `tests/turns_model.rs`, which runs these functions.
// Verus generates undocumented accessors.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants), and its
// slice specs name `len()`, not `is_empty()`.
#![allow(clippy::indexing_slicing, clippy::len_zero, clippy::ptr_arg)]
use alloc::vec::Vec;

use vstd::prelude::*;

use crate::ownership::{Millis, OwnerId, Principal};

verus! {

/// Who holds a slot or waits for one, and since when: for a holder, when it got
/// it; for one waiting, when it last asked.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Turn {
    /// The owner that asked.
    pub owner: OwnerId,
    /// Its sandbox.
    pub principal: Principal,
    /// Since when.
    pub at: Millis,
}

/// The slots and the line for them.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Turns {
    slots: usize,
    held: Vec<Turn>,
    /// The longest waiting first.
    waiting: Vec<Turn>,
}

/// Whether `turn` is less than a `lease` old at `now`.
pub open spec fn recent(turn: Turn, now: Millis, lease: Millis) -> bool {
    (if now.0 >= turn.at.0 { now.0 - turn.at.0 } else { 0int }) < lease.0
}

pub open spec fn owns_one(s: Seq<Turn>, owner: OwnerId) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]).owner == owner
}

pub open spec fn seats(s: Seq<Turn>, principal: Principal) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]).principal == principal
}

/// No owner is in `s` twice.
pub open spec fn one_owner(s: Seq<Turn>) -> bool {
    forall|i: int, j: int|
        0 <= i < s.len() && 0 <= j < s.len() && i != j ==> (#[trigger] s[i]).owner
            != (#[trigger] s[j]).owner
}

/// No sandbox is in `s` twice.
pub open spec fn one_principal(s: Seq<Turn>) -> bool {
    forall|i: int, j: int|
        0 <= i < s.len() && 0 <= j < s.len() && i != j ==> (#[trigger] s[i]).principal
            != (#[trigger] s[j]).principal
}

/// No sandbox is in both.
pub open spec fn apart(a: Seq<Turn>, b: Seq<Turn>) -> bool {
    forall|i: int, j: int|
        0 <= i < a.len() && 0 <= j < b.len() ==> (#[trigger] a[i]).principal
            != (#[trigger] b[j]).principal
}

/// The entries of `s` that `mask` marks, in order.
pub open spec fn picked(s: Seq<Turn>, mask: Seq<bool>) -> Seq<Turn>
    decreases s.len(),
{
    if s.len() == 0 {
        s
    } else {
        let before = picked(s.drop_last(), mask);
        if mask[s.len() - 1] { before.push(s.last()) } else { before }
    }
}

pub open spec fn recent_mask(s: Seq<Turn>, now: Millis, lease: Millis) -> Seq<bool> {
    Seq::new(s.len(), |i: int| recent(s[i], now, lease))
}

pub open spec fn other_mask(s: Seq<Turn>, owner: OwnerId) -> Seq<bool> {
    Seq::new(s.len(), |i: int| s[i].owner != owner)
}

/// The line once those that stopped asking have gone.
pub open spec fn alive(s: Seq<Turn>, now: Millis, lease: Millis) -> Seq<Turn> {
    picked(s, recent_mask(s, now, lease))
}

/// `k` is where `principal` stands in `s`, or its end if it is not in it.
pub open spec fn is_place(s: Seq<Turn>, principal: Principal, k: int) -> bool {
    &&& 0 <= k <= s.len()
    &&& forall|j: int| 0 <= j < k ==> (#[trigger] s[j]).principal != principal
    &&& k < s.len() ==> s[k].principal == principal
}

/// What is left of `owed` after a step that did, or did not, free a slot.
pub open spec fn less(owed: int, freed: bool) -> int {
    if freed && owed > 0 { owed - 1 } else { owed }
}

impl Turns {
    pub closed spec fn cap(&self) -> int {
        self.slots as int
    }

    pub closed spec fn held_seq(&self) -> Seq<Turn> {
        self.held@
    }

    pub closed spec fn waiting_seq(&self) -> Seq<Turn> {
        self.waiting@
    }

    /// Never more holders than slots, no owner with two, and each sandbox
    /// holds or waits once.
    pub open spec fn inv(&self) -> bool {
        &&& self.held_seq().len() <= self.cap()
        &&& one_owner(self.held_seq())
        &&& one_principal(self.held_seq())
        &&& one_principal(self.waiting_seq())
        &&& apart(self.held_seq(), self.waiting_seq())
    }

    pub open spec fn free(&self) -> int {
        self.cap() - self.held_seq().len()
    }

    pub open spec fn holds(&self, owner: OwnerId) -> bool {
        owns_one(self.held_seq(), owner)
    }

    /// Whether the slot of `principal`'s sandbox is taken.
    pub open spec fn sits(&self, principal: Principal) -> bool {
        seats(self.held_seq(), principal)
    }

    /// `owner` has had its slot for a `lease` or more.
    pub open spec fn overdue(&self, owner: OwnerId, now: Millis, lease: Millis) -> bool {
        exists|i: int|
            0 <= i < self.held_seq().len() && (#[trigger] self.held_seq()[i]).owner == owner
                && !recent(self.held_seq()[i], now, lease)
    }

    /// `principal` is `k`th in line, from zero.
    pub open spec fn waits(&self, principal: Principal, k: int) -> bool {
        0 <= k < self.waiting_seq().len() && self.waiting_seq()[k].principal == principal
    }

    /// The ranking: how many more slots must come free before the `k`th in
    /// line can have one.
    pub open spec fn owed(&self, k: int) -> int {
        if k + 1 > self.free() { k + 1 - self.free() } else { 0 }
    }

    /// `principal` is in line and owed at most `most`.
    pub open spec fn closes(&self, principal: Principal, most: int) -> bool {
        exists|k: int| #[trigger] self.waits(principal, k) && self.owed(k) <= most
    }

    /// `slots` slots, all free.
    #[must_use]
    pub const fn new(slots: usize) -> (turns: Self)
        ensures
            turns.inv(),
            turns.cap() == slots as int,
            turns.held_seq().len() == 0,
            turns.waiting_seq().len() == 0,
    {
        Self { slots, held: Vec::new(), waiting: Vec::new() }
    }

    /// Whether `owner` has a slot, now or from before. One that has keeps the
    /// time it got it, so that asking does not put off the lease. One told no
    /// has its place in line.
    pub fn claim(
        &mut self,
        owner: OwnerId,
        principal: Principal,
        now: Millis,
        lease: Millis,
    ) -> (granted: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            old(self).holds(owner) ==> granted && *final(self) == *old(self),
            // Its sandbox's slot is taken: only the lapsed leave the line.
            (!old(self).holds(owner) && old(self).sits(principal)) ==> !granted
                && final(self).held_seq() == old(self).held_seq() && final(self).waiting_seq()
                == alive(old(self).waiting_seq(), now, lease),
            // Otherwise it keeps its place, or joins at the back, and gets a
            // slot exactly when fewer stand ahead of it than slots are free.
            (!old(self).holds(owner) && !old(self).sits(principal)) ==> forall|a: int|
                #[trigger] is_place(alive(old(self).waiting_seq(), now, lease), principal, a) ==> {
                    let line = alive(old(self).waiting_seq(), now, lease);
                    let turn = Turn { owner, principal, at: now };
                    &&& granted == (a < old(self).free())
                    &&& granted ==> final(self).held_seq() == old(self).held_seq().push(turn)
                        && final(self).waiting_seq() == (if a < line.len() {
                        line.remove(a)
                    } else {
                        line
                    })
                    &&& !granted ==> final(self).held_seq() == old(self).held_seq()
                        && final(self).waiting_seq() == (if a < line.len() {
                        line.update(a, turn)
                    } else {
                        line.push(turn)
                    })
                },
            // Ranking: no other sandbox's ask puts anyone further off.
            forall|p: Principal, k: int|
                #[trigger] old(self).waits(p, k) && p != principal && recent(
                    old(self).waiting_seq()[k],
                    now,
                    lease,
                ) ==> final(self).closes(p, old(self).owed(k)),
            // Liveness: one owed nothing that asks within its lease is served,
            // and one not served is no further off.
            forall|k: int|
                #[trigger] old(self).waits(principal, k) && recent(
                    old(self).waiting_seq()[k],
                    now,
                    lease,
                ) && !old(self).holds(owner) ==> (old(self).owed(k) == 0 ==> granted) && (!granted
                    ==> final(self).closes(principal, old(self).owed(k))),
    {
        if has_owner(&self.held, owner) {
            proof {
                assert forall|p: Principal, k: int| #[trigger] old(self).waits(p, k) implies self.closes(
                    p,
                    old(self).owed(k),
                ) by {
                    assert(self.waits(p, k));
                }
            }
            return true;
        }
        let ghost before = self.waiting@;
        let ghost mask = recent_mask(before, now, lease);
        let marks = recents(&self.waiting, now, lease);
        self.waiting = sieve(&self.waiting, &marks);
        let ghost line = self.waiting@;
        proof {
            picked_facts(before, mask);
            within_self(self.held@);
            still_apart(self.held@, before, self.held@, line);
        }
        // Its sandbox's slot is taken: it gets in line once that one is free.
        if has_principal(&self.held, principal) {
            proof {
                assert forall|p: Principal, k: int|
                    #[trigger] old(self).waits(p, k) && recent(before[k], now, lease) implies p
                    != principal && self.closes(p, old(self).owed(k)) by {
                    let j = survivor(before, mask, k);
                    assert(self.waits(p, j));
                }
            }
            return false;
        }
        let turn = Turn { owner, principal, at: now };
        let ahead = find_place(&self.waiting, principal);
        proof {
            assert forall|a: int| #[trigger] is_place(line, principal, a) implies a == ahead by {
                if a < ahead {
                    assert(line[a].principal == principal);
                } else if a > ahead {
                    assert(line[ahead as int].principal == principal);
                }
            }
            assert forall|j: int| 0 <= j < line.len() && j != ahead implies (
            #[trigger] line[j]).principal != principal by {
                if j > ahead {
                    assert(line[ahead as int].principal == principal);
                }
            }
        }
        if ahead < self.waiting.len() {
            self.waiting.set(ahead, turn);
        } else {
            self.waiting.push(turn);
        }
        let ghost lined = self.waiting@;
        proof {
            assert forall|a: int, b: int|
                0 <= a < lined.len() && 0 <= b < lined.len() && a != b implies (
            #[trigger] lined[a]).principal != (#[trigger] lined[b]).principal by {
                if a == ahead {
                    assert(lined[b] == line[b]);
                } else if b == ahead {
                    assert(lined[a] == line[a]);
                } else {
                    assert(lined[a] == line[a] && lined[b] == line[b]);
                }
            }
            assert forall|i: int, j: int|
                0 <= i < self.held@.len() && 0 <= j < lined.len() implies (
            #[trigger] self.held@[i]).principal != (#[trigger] lined[j]).principal by {
                if j != ahead {
                    assert(lined[j] == line[j]);
                }
            }
        }
        // Every free slot is spoken for by those ahead.
        if ahead >= self.slots - self.held.len() {
            proof {
                assert forall|p: Principal, k: int|
                    #[trigger] old(self).waits(p, k) && recent(before[k], now, lease) implies self.closes(
                    p,
                    old(self).owed(k),
                ) && (p == principal ==> ahead <= k) by {
                    let j = survivor(before, mask, k);
                    if p == principal {
                        assert(is_place(line, principal, j));
                    } else {
                        assert(j != ahead);
                    }
                    assert(self.waits(p, j));
                }
            }
            return false;
        }
        self.waiting.remove(ahead);
        self.held.push(turn);
        proof {
            let rest = self.waiting@;
            let held = self.held@;
            assert(rest =~= (if ahead < line.len() { line.remove(ahead as int) } else { line }));
            assert forall|i: int, j: int|
                0 <= i < held.len() && 0 <= j < held.len() && i != j implies (
            #[trigger] held[i]).owner != (#[trigger] held[j]).owner && held[i].principal
                != held[j].principal by {
                if i < old(self).held@.len() {
                    assert(held[i] == old(self).held@[i]);
                }
                if j < old(self).held@.len() {
                    assert(held[j] == old(self).held@[j]);
                }
            }
            assert forall|a: int, b: int|
                0 <= a < rest.len() && 0 <= b < rest.len() && a != b implies (
            #[trigger] rest[a]).principal != (#[trigger] rest[b]).principal by {
                let x = if a < ahead { a } else { a + 1 };
                let y = if b < ahead { b } else { b + 1 };
                assert(rest[a] == lined[x] && rest[b] == lined[y]);
            }
            assert forall|i: int, j: int|
                0 <= i < held.len() && 0 <= j < rest.len() implies (
            #[trigger] held[i]).principal != (#[trigger] rest[j]).principal by {
                let x = if j < ahead { j } else { j + 1 };
                assert(rest[j] == lined[x]);
                if i < old(self).held@.len() {
                    assert(held[i] == old(self).held@[i]);
                } else {
                    assert(lined[ahead as int] == turn);
                }
            }
            assert forall|p: Principal, k: int|
                #[trigger] old(self).waits(p, k) && p != principal && recent(before[k], now, lease)
                    implies self.closes(p, old(self).owed(k)) by {
                let j = survivor(before, mask, k);
                assert(j != ahead);
                let x = if j < ahead { j } else { j - 1 };
                assert(rest[x] == line[j]);
                assert(self.waits(p, x));
            }
        }
        true
    }

    /// `owner` is done: its slot, or its place, is free.
    pub fn release(&mut self, owner: OwnerId)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).held_seq() == picked(
                old(self).held_seq(),
                other_mask(old(self).held_seq(), owner),
            ),
            final(self).waiting_seq() == picked(
                old(self).waiting_seq(),
                other_mask(old(self).waiting_seq(), owner),
            ),
            !final(self).holds(owner),
            // A holder's release frees exactly one slot.
            final(self).free() == old(self).free() + (if old(self).holds(owner) {
                1int
            } else {
                0int
            }),
            // Ranking: it brings everyone else in line one nearer.
            forall|p: Principal, k: int|
                #[trigger] old(self).waits(p, k) && old(self).waiting_seq()[k].owner != owner
                    ==> final(self).closes(p, less(old(self).owed(k), old(self).holds(owner))),
    {
        let ghost held = self.held@;
        let ghost line = self.waiting@;
        let ghost held_mask = other_mask(held, owner);
        let ghost line_mask = other_mask(line, owner);
        let held_marks = others(&self.held, owner);
        let line_marks = others(&self.waiting, owner);
        self.held = sieve(&self.held, &held_marks);
        self.waiting = sieve(&self.waiting, &line_marks);
        proof {
            picked_facts(held, held_mask);
            picked_facts(line, line_mask);
            still_apart(held, line, self.held@, self.waiting@);
            one_less(held, held_mask, owner);
            assert forall|i: int| 0 <= i < self.held@.len() implies (
            #[trigger] self.held@[i]).owner != owner by {
                assert(from_source(held, held_mask, i, self.held@[i]));
                let s = choose|s: int|
                    i <= s < held.len() && held_mask[s] && #[trigger] held[s] == self.held@[i];
                assert(held[s].owner != owner);
            }
            assert forall|p: Principal, k: int|
                #[trigger] old(self).waits(p, k) && line[k].owner != owner implies self.closes(
                p,
                less(old(self).owed(k), old(self).holds(owner)),
            ) by {
                let j = survivor(line, line_mask, k);
                assert(self.waits(p, j));
            }
        }
    }

    /// The holders that have had a slot for a `lease` or more.
    #[must_use]
    pub fn stale(&self, now: Millis, lease: Millis) -> (old_holders: Vec<OwnerId>)
        ensures
            // Only those,
            forall|k: int|
                0 <= k < old_holders@.len() ==> self.overdue(
                    #[trigger] old_holders@[k],
                    now,
                    lease,
                ),
            // and all of them.
            forall|i: int|
                0 <= i < self.held_seq().len() && !recent(
                    #[trigger] self.held_seq()[i],
                    now,
                    lease,
                ) ==> old_holders@.contains(self.held_seq()[i].owner),
    {
        let mut found: Vec<OwnerId> = Vec::new();
        let mut i: usize = 0;
        while i < self.held.len()
            invariant
                i <= self.held.len(),
                forall|k: int|
                    0 <= k < found@.len() ==> self.overdue(#[trigger] found@[k], now, lease),
                forall|j: int|
                    0 <= j < i && !recent(#[trigger] self.held@[j], now, lease)
                        ==> found@.contains(self.held@[j].owner),
            decreases self.held.len() - i,
        {
            let turn = self.held[i];
            if !is_recent(turn, now, lease) {
                let ghost was = found@;
                found.push(turn.owner);
                proof {
                    assert(found@[was.len() as int] == turn.owner);
                    assert forall|j: int|
                        0 <= j <= i && !recent(#[trigger] self.held@[j], now, lease) implies found@.contains(
                        self.held@[j].owner,
                    ) by {
                        if j < i {
                            assert(was.contains(self.held@[j].owner));
                            let k = choose|k: int|
                                0 <= k < was.len() && was[k] == self.held@[j].owner;
                            assert(found@[k] == was[k]);
                        }
                    }
                    assert forall|k: int| 0 <= k < found@.len() implies self.overdue(
                        #[trigger] found@[k],
                        now,
                        lease,
                    ) by {
                        if k < was.len() {
                            assert(found@[k] == was[k]);
                        } else {
                            assert(self.held_seq()[i as int].owner == found@[k]);
                        }
                    }
                }
            }
            i += 1;
        }
        found
    }

    /// Forget those `keep` says no to.
    pub fn retain<F: Fn(&OwnerId) -> bool>(&mut self, keep: F)
        requires
            old(self).inv(),
            forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).free() >= old(self).free(),
            forall|i: int|
                0 <= i < final(self).held_seq().len() ==> call_ensures(
                    keep,
                    (&(#[trigger] final(self).held_seq()[i]).owner,),
                    true,
                ),
            forall|i: int|
                0 <= i < final(self).waiting_seq().len() ==> call_ensures(
                    keep,
                    (&(#[trigger] final(self).waiting_seq()[i]).owner,),
                    true,
                ),
            // Ranking: it puts no one it keeps further off.
            forall|p: Principal, k: int|
                #[trigger] old(self).waits(p, k) && !call_ensures(
                    keep,
                    (&old(self).waiting_seq()[k].owner,),
                    false,
                ) ==> final(self).closes(p, old(self).owed(k)),
    {
        let ghost held = self.held@;
        let ghost line = self.waiting@;
        let (held_marks, line_marks) = verdicts(&self.held, &self.waiting, keep);
        self.held = sieve(&self.held, &held_marks);
        self.waiting = sieve(&self.waiting, &line_marks);
        proof {
            picked_facts(held, held_marks@);
            picked_facts(line, line_marks@);
            still_apart(held, line, self.held@, self.waiting@);
            assert forall|i: int| 0 <= i < self.held@.len() implies call_ensures(
                keep,
                (&(#[trigger] self.held@[i]).owner,),
                true,
            ) by {
                assert(from_source(held, held_marks@, i, self.held@[i]));
                let s = choose|s: int|
                    i <= s < held.len() && held_marks@[s] && #[trigger] held[s] == self.held@[i];
                assert(call_ensures(keep, (&held[s].owner,), held_marks@[s]));
            }
            assert forall|i: int| 0 <= i < self.waiting@.len() implies call_ensures(
                keep,
                (&(#[trigger] self.waiting@[i]).owner,),
                true,
            ) by {
                assert(from_source(line, line_marks@, i, self.waiting@[i]));
                let s = choose|s: int|
                    i <= s < line.len() && line_marks@[s] && #[trigger] line[s] == self.waiting@[i];
                assert(call_ensures(keep, (&line[s].owner,), line_marks@[s]));
            }
            assert forall|p: Principal, k: int|
                #[trigger] old(self).waits(p, k) && !call_ensures(keep, (&line[k].owner,), false)
                    implies self.closes(p, old(self).owed(k)) by {
                assert(call_ensures(keep, (&line[k].owner,), line_marks@[k]));
                let j = survivor(line, line_marks@, k);
                assert(self.waits(p, j));
            }
        }
    }
}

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

/// Liveness. Take any run of [`Turns::claim`], [`Turns::release`] and
/// [`Turns::retain`] over which `principal`, `k`th in line at its start, asks
/// within every lease and is neither released nor forgotten. Each step then
/// keeps it in line no further off, and one nearer where a holder was released
/// (`frees[i]`): those three say so in their `ensures`. After `k + 1` releases
/// it is owed nothing, so its next ask is served ([`Turns::claim`]).
///
/// Fairness axioms: the waiting owner asks at least once a lease, and holders
/// are released (the server's tick releases every one [`Turns::stale`] names).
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

/// `t` is an entry of `s` that `mask` marks, at `k` or later.
spec fn from_source(s: Seq<Turn>, mask: Seq<bool>, k: int, t: Turn) -> bool {
    exists|i: int| k <= i < s.len() && mask[i] && #[trigger] s[i] == t
}

/// `t` is in `r`, at `i` or earlier.
spec fn lands(r: Seq<Turn>, i: int, t: Turn) -> bool {
    exists|k: int| 0 <= k <= i && k < r.len() && #[trigger] r[k] == t
}

spec fn member(s: Seq<Turn>, t: Turn) -> bool {
    exists|i: int| 0 <= i < s.len() && #[trigger] s[i] == t
}

/// Every entry of `r` is one of `s`.
spec fn within(r: Seq<Turn>, s: Seq<Turn>) -> bool {
    forall|k: int| 0 <= k < r.len() ==> member(s, #[trigger] r[k])
}

proof fn within_self(s: Seq<Turn>)
    ensures within(s, s),
{
    assert forall|k: int| 0 <= k < s.len() implies member(s, #[trigger] s[k]) by {}
}

/// Taking entries out keeps their order, moves none back and doubles none.
proof fn picked_facts(s: Seq<Turn>, mask: Seq<bool>)
    requires mask.len() >= s.len(),
    ensures
        picked(s, mask).len() <= s.len(),
        forall|k: int|
            0 <= k < picked(s, mask).len() ==> from_source(s, mask, k, #[trigger] picked(s, mask)[k]),
        forall|i: int|
            0 <= i < s.len() && mask[i] ==> lands(picked(s, mask), i, #[trigger] s[i]),
        within(picked(s, mask), s),
        one_owner(s) ==> one_owner(picked(s, mask)),
        one_principal(s) ==> one_principal(picked(s, mask)),
    decreases s.len(),
{
    if s.len() > 0 {
        let n = s.len() - 1;
        let head = s.drop_last();
        picked_facts(head, mask);
        let kept = picked(head, mask);
        let r = picked(s, mask);
        assert(r == (if mask[n] { kept.push(s.last()) } else { kept }));
        assert forall|k: int| 0 <= k < r.len() implies from_source(s, mask, k, #[trigger] r[k]) by {
            if k < kept.len() {
                assert(from_source(head, mask, k, kept[k]));
                let i = choose|i: int| k <= i < head.len() && mask[i] && #[trigger] head[i] == kept[k];
                assert(s[i] == r[k]);
            } else {
                assert(s[n] == r[k]);
            }
        }
        assert forall|i: int| 0 <= i < s.len() && mask[i] implies lands(r, i, #[trigger] s[i]) by {
            if i < n {
                assert(head[i] == s[i]);
                assert(lands(kept, i, head[i]));
                let k = choose|k: int| 0 <= k <= i && k < kept.len() && #[trigger] kept[k] == head[i];
                assert(r[k] == s[i]);
            } else {
                assert(r[kept.len() as int] == s[i]);
            }
        }
        assert forall|k: int| 0 <= k < r.len() implies member(s, #[trigger] r[k]) by {
            assert(from_source(s, mask, k, r[k]));
        }
        if one_owner(s) {
            assert forall|i: int, j: int|
                0 <= i < head.len() && 0 <= j < head.len() && i != j implies (
            #[trigger] head[i]).owner != (#[trigger] head[j]).owner by {
                assert(head[i] == s[i] && head[j] == s[j]);
            }
            assert forall|a: int, b: int|
                0 <= a < r.len() && 0 <= b < r.len() && a != b implies (#[trigger] r[a]).owner
                != (#[trigger] r[b]).owner by {
                if a < kept.len() && b < kept.len() {
                    assert(r[a] == kept[a] && r[b] == kept[b]);
                } else {
                    let k = if a < kept.len() { a } else { b };
                    assert(from_source(head, mask, k, kept[k]));
                    let i = choose|i: int|
                        k <= i < head.len() && mask[i] && #[trigger] head[i] == kept[k];
                    assert(s[i].owner != s[n].owner);
                }
            }
        }
        if one_principal(s) {
            assert forall|i: int, j: int|
                0 <= i < head.len() && 0 <= j < head.len() && i != j implies (
            #[trigger] head[i]).principal != (#[trigger] head[j]).principal by {
                assert(head[i] == s[i] && head[j] == s[j]);
            }
            assert forall|a: int, b: int|
                0 <= a < r.len() && 0 <= b < r.len() && a != b implies (#[trigger] r[a]).principal
                != (#[trigger] r[b]).principal by {
                if a < kept.len() && b < kept.len() {
                    assert(r[a] == kept[a] && r[b] == kept[b]);
                } else {
                    let k = if a < kept.len() { a } else { b };
                    assert(from_source(head, mask, k, kept[k]));
                    let i = choose|i: int|
                        k <= i < head.len() && mask[i] && #[trigger] head[i] == kept[k];
                    assert(s[i].principal != s[n].principal);
                }
            }
        }
    }
}

/// Where the `k`th entry, kept, now is.
proof fn survivor(s: Seq<Turn>, mask: Seq<bool>, k: int) -> (j: int)
    requires mask.len() >= s.len(), 0 <= k < s.len(), mask[k],
    ensures 0 <= j <= k, j < picked(s, mask).len(), picked(s, mask)[j] == s[k],
{
    picked_facts(s, mask);
    assert(lands(picked(s, mask), k, s[k]));
    choose|j: int| 0 <= j <= k && j < picked(s, mask).len() && #[trigger] picked(s, mask)[j] == s[k]
}

proof fn still_apart(a: Seq<Turn>, b: Seq<Turn>, fewer_a: Seq<Turn>, fewer_b: Seq<Turn>)
    requires apart(a, b), within(fewer_a, a), within(fewer_b, b),
    ensures apart(fewer_a, fewer_b),
{
    assert forall|i: int, j: int|
        0 <= i < fewer_a.len() && 0 <= j < fewer_b.len() implies (#[trigger] fewer_a[i]).principal
        != (#[trigger] fewer_b[j]).principal by {
        assert(member(a, fewer_a[i]));
        assert(member(b, fewer_b[j]));
        let x = choose|x: int| 0 <= x < a.len() && #[trigger] a[x] == fewer_a[i];
        let y = choose|y: int| 0 <= y < b.len() && #[trigger] b[y] == fewer_b[j];
        assert(a[x].principal != b[y].principal);
    }
}

/// An owner is there once at most, so taking it out takes at most one.
proof fn one_less(s: Seq<Turn>, mask: Seq<bool>, owner: OwnerId)
    requires
        mask.len() >= s.len(),
        one_owner(s),
        forall|i: int| 0 <= i < s.len() ==> mask[i] == ((#[trigger] s[i]).owner != owner),
    ensures
        picked(s, mask).len() == s.len() - (if owns_one(s, owner) { 1int } else { 0int }),
    decreases s.len(),
{
    if s.len() > 0 {
        let n = s.len() - 1;
        let head = s.drop_last();
        assert forall|i: int, j: int|
            0 <= i < head.len() && 0 <= j < head.len() && i != j implies (#[trigger] head[i]).owner
            != (#[trigger] head[j]).owner by {
            assert(head[i] == s[i] && head[j] == s[j]);
        }
        assert forall|i: int| 0 <= i < head.len() implies mask[i] == ((#[trigger] head[i]).owner
            != owner) by {
            assert(head[i] == s[i]);
        }
        one_less(head, mask, owner);
        assert(mask[n] == (s[n].owner != owner));
        if s[n].owner == owner {
            assert forall|i: int| 0 <= i < head.len() implies (#[trigger] head[i]).owner != owner by {
                assert(head[i] == s[i]);
                assert(s[i].owner != s[n].owner);
            }
            assert(s[n].owner == owner);
        } else {
            if owns_one(s, owner) {
                let i = choose|i: int| 0 <= i < s.len() && (#[trigger] s[i]).owner == owner;
                assert(head[i].owner == owner);
            }
            if owns_one(head, owner) {
                let i = choose|i: int| 0 <= i < head.len() && (#[trigger] head[i]).owner == owner;
                assert(s[i].owner == owner);
            }
        }
    }
}

fn is_recent(turn: Turn, now: Millis, lease: Millis) -> (yes: bool)
    ensures yes == recent(turn, now, lease),
{
    now.0.saturating_sub(turn.at.0) < lease.0
}

fn has_owner(s: &Vec<Turn>, owner: OwnerId) -> (found: bool)
    ensures found == owns_one(s@, owner),
{
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] s@[j]).owner != owner,
        decreases s.len() - i,
    {
        if s[i].owner.0 == owner.0 {
            return true;
        }
        i += 1;
    }
    false
}

fn has_principal(s: &Vec<Turn>, principal: Principal) -> (found: bool)
    ensures found == seats(s@, principal),
{
    find_place(s, principal) < s.len()
}

fn find_place(s: &Vec<Turn>, principal: Principal) -> (k: usize)
    ensures is_place(s@, principal, k as int),
{
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] s@[j]).principal != principal,
        decreases s.len() - i,
    {
        if s[i].principal.0 == principal.0 {
            return i;
        }
        i += 1;
    }
    i
}

fn recents(s: &Vec<Turn>, now: Millis, lease: Millis) -> (mask: Vec<bool>)
    ensures mask@ == recent_mask(s@, now, lease),
{
    let mut mask: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            mask@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] mask@[j] == recent(s@[j], now, lease),
        decreases s.len() - i,
    {
        mask.push(is_recent(s[i], now, lease));
        i += 1;
    }
    assert(mask@ =~= recent_mask(s@, now, lease));
    mask
}

fn others(s: &Vec<Turn>, owner: OwnerId) -> (mask: Vec<bool>)
    ensures mask@ == other_mask(s@, owner),
{
    let mut mask: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s.len(),
            mask@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] mask@[j] == (s@[j].owner != owner),
        decreases s.len() - i,
    {
        mask.push(s[i].owner.0 != owner.0);
        i += 1;
    }
    assert(mask@ =~= other_mask(s@, owner));
    mask
}

/// What `keep` says of each holder and each in line.
fn verdicts<F: Fn(&OwnerId) -> bool>(held: &Vec<Turn>, line: &Vec<Turn>, keep: F) -> (marks: (
    Vec<bool>,
    Vec<bool>,
))
    requires forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
    ensures
        marks.0@.len() == held@.len(),
        marks.1@.len() == line@.len(),
        forall|j: int|
            0 <= j < held@.len() ==> call_ensures(keep, (&held@[j].owner,), #[trigger] marks.0@[j]),
        forall|j: int|
            0 <= j < line@.len() ==> call_ensures(keep, (&line@[j].owner,), #[trigger] marks.1@[j]),
{
    let mut first: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < held.len()
        invariant
            i <= held.len(),
            first@.len() == i,
            forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
            forall|j: int|
                0 <= j < i ==> call_ensures(keep, (&held@[j].owner,), #[trigger] first@[j]),
        decreases held.len() - i,
    {
        let owner = held[i].owner;
        assert(call_requires(keep, (&owner,)));
        first.push(keep(&owner));
        i += 1;
    }
    let mut second: Vec<bool> = Vec::new();
    let mut k: usize = 0;
    while k < line.len()
        invariant
            k <= line.len(),
            second@.len() == k,
            first@.len() == held@.len(),
            forall|j: int|
                0 <= j < held@.len() ==> call_ensures(keep, (&held@[j].owner,), #[trigger] first@[j]),
            forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
            forall|j: int|
                0 <= j < k ==> call_ensures(keep, (&line@[j].owner,), #[trigger] second@[j]),
        decreases line.len() - k,
    {
        let owner = line[k].owner;
        assert(call_requires(keep, (&owner,)));
        second.push(keep(&owner));
        k += 1;
    }
    (first, second)
}

/// The entries of `s` that `mask` marks.
fn sieve(s: &Vec<Turn>, mask: &Vec<bool>) -> (kept: Vec<Turn>)
    requires mask@.len() == s@.len(),
    ensures kept@ == picked(s@, mask@),
{
    let mut kept: Vec<Turn> = Vec::new();
    let mut i: usize = 0;
    assert(s@.take(0) =~= Seq::<Turn>::empty());
    while i < s.len()
        invariant
            i <= s.len(),
            mask@.len() == s@.len(),
            kept@ == picked(s@.take(i as int), mask@),
        decreases s.len() - i,
    {
        proof {
            assert(s@.take(i + 1).drop_last() =~= s@.take(i as int));
            assert(s@.take(i + 1).last() == s@[i as int]);
            reveal_with_fuel(picked, 2);
        }
        if mask[i] {
            kept.push(s[i]);
        }
        i += 1;
    }
    assert(s@.take(s@.len() as int) =~= s@);
    kept
}

} // verus!

impl Turns {
    /// Those holding a slot.
    #[must_use]
    pub fn held(&self) -> &[Turn] {
        &self.held
    }

    /// Those waiting, the longest first.
    #[must_use]
    pub fn waiting(&self) -> &[Turn] {
        &self.waiting
    }
}
