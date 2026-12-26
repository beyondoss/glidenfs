//! Whose turn it is where few may hold something at once: the partial NAMES a
//! server keeps after a restart. A slot that comes free goes to whoever has
//! waited longest, so that an owner dropped for not finishing joins at the back
//! and cannot take its slot straight back.
//!
//! One slot and one place in line for each principal. A place is kept for as
//! long as its owner asks again within a lease: one that stops asking cannot
//! hold up those behind it for longer.
//!
//! A holder the server has begun to work for ([`Turns::work`]) keeps its slot
//! until it is released or renewed: what the slot bounds is in the server's
//! memory until then, however long that takes. One renewed
//! ([`Turns::renew`]) has a lease more: a holder that goes on keeps its slot,
//! one that stops loses it.
//!
//! A renewed slot is taken back [`HOLD_LEASES`] after its first renewal all
//! the same: how much a holder has to do is its own to say.
//!
//! An owner that asks and is not served may be forgiven by the server's clock
//! for recalled grants, for [`FORGIVEN_LEASES`] from the first time it was
//! ([`Turns::forgive`]): whatever stands in its way, and whatever any owner
//! does meanwhile.
//!
//! Under the axioms that a waiting owner asks at least once a lease and that
//! the server's work ends, it is served: those ahead of it only leave, each
//! served or dropped. Verus proves [`Turns::inv`], what each call does and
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
use scan::{
    find_place, has_owner, has_principal, is_recent, is_spent, or_working, others, recents, sieve,
    verdicts,
};

#[cfg(verus_keep_ghost)]
mod lemmas;
pub mod liveness;
mod scan;

#[cfg(verus_keep_ghost)]
use lemmas::{from_source, one_less, picked_facts, still_apart, survivor, within_self};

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
    /// The server works on what the slot holds: no lease takes it back.
    pub working: bool,
    /// Since when it has been renewed: [`HOLD_LEASES`] from then it is taken
    /// back, however often it is renewed.
    pub since: Option<Millis>,
}

/// The leases a slot is kept for, at the most, from the first time its holder
/// is renewed (the server: once the names are looked up). One full lease of
/// silence already takes it back, a repeat runs at the server's speed, and one
/// dropped loses nothing that ran, so two are enough.
pub const HOLD_LEASES: u64 = 2;

/// The leases for which an owner that waits for a slot is forgiven, counted
/// from its first wait. Long beside what a repeat keeps a slot for
/// ([`HOLD_LEASES`]), so that one dropped part way waits again forgiven; and
/// an end, so that no mix of owners keeps one forgiven for ever.
pub const FORGIVEN_LEASES: u64 = 20;

/// When an owner was first forgiven a wait.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Waited {
    pub owner: OwnerId,
    pub first: Millis,
}

/// The slots and the line for them.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Turns {
    slots: usize,
    held: Vec<Turn>,
    /// The longest waiting first.
    waiting: Vec<Turn>,
    /// Every owner that has had to wait. None is forgotten, or it would be
    /// forgiven anew: the server asks only for owners whose logs it loaded
    /// when it started.
    waited: Vec<Waited>,
}

/// No owner has two first waits.
pub open spec fn one_first(s: Seq<Waited>) -> bool {
    forall|i: int, j: int|
        0 <= i < s.len() && 0 <= j < s.len() && i != j ==> (#[trigger] s[i]).owner
            != (#[trigger] s[j]).owner
}

/// How long ago `first` was.
pub open spec fn since_first(first: Millis, now: Millis) -> int {
    if now.0 >= first.0 { now.0 - first.0 } else { 0int }
}

/// No first wait of `before` is another, or gone, in `after`.
pub open spec fn keeps_waits(before: Turns, after: Turns) -> bool {
    forall|o: OwnerId|
        (#[trigger] before.first_waited(o)) is Some ==> after.first_waited(o)
            == before.first_waited(o)
}

/// Whether `turn` is less than a `lease` old at `now`.
pub open spec fn recent(turn: Turn, now: Millis, lease: Millis) -> bool {
    (if now.0 >= turn.at.0 { now.0 - turn.at.0 } else { 0int }) < lease.0
}

/// The slot has been renewed for as long as it may be.
pub open spec fn spent(turn: Turn, now: Millis, lease: Millis) -> bool {
    turn.since matches Some(since) && now.0 >= since.0 && now.0 - since.0 >= HOLD_LEASES
        * lease.0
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

/// `s` with what `owner` holds stamped anew: got at `at`, or when it was, and
/// worked on or not.
pub open spec fn restamped(s: Seq<Turn>, owner: OwnerId, at: Option<Millis>, working: bool) -> Seq<
    Turn,
> {
    Seq::new(
        s.len(),
        |i: int|
            if s[i].owner == owner {
                Turn {
                    owner: s[i].owner,
                    principal: s[i].principal,
                    at: match at {
                        Some(t) => t,
                        None => s[i].at,
                    },
                    working,
                    since: match (s[i].since, at) {
                        (None, Some(t)) => Some(t),
                        _ => s[i].since,
                    },
                }
            } else {
                s[i]
            },
    )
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

    pub closed spec fn waited_seq(&self) -> Seq<Waited> {
        self.waited@
    }

    /// When `owner` was first forgiven a wait.
    pub open spec fn first_waited(&self, owner: OwnerId) -> Option<Millis> {
        let s = self.waited_seq();
        if exists|i: int| 0 <= i < s.len() && (#[trigger] s[i]).owner == owner {
            Some(s[choose|i: int| 0 <= i < s.len() && (#[trigger] s[i]).owner == owner].first)
        } else {
            None
        }
    }

    /// Never more holders than slots, no owner with two, and each sandbox
    /// holds or waits once.
    pub open spec fn inv(&self) -> bool {
        &&& self.held_seq().len() <= self.cap()
        &&& one_owner(self.held_seq())
        &&& one_principal(self.held_seq())
        &&& one_principal(self.waiting_seq())
        &&& apart(self.held_seq(), self.waiting_seq())
        &&& one_first(self.waited_seq())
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

    /// `owner` has had its slot for a `lease` or more, and the server is not at
    /// work on it.
    pub open spec fn overdue(&self, owner: OwnerId, now: Millis, lease: Millis) -> bool {
        exists|i: int|
            0 <= i < self.held_seq().len() && (#[trigger] self.held_seq()[i]).owner == owner
                && !self.held_seq()[i].working && (!recent(self.held_seq()[i], now, lease)
                || spent(self.held_seq()[i], now, lease))
    }

    /// `owner` holds a slot it has had for as long as it may.
    pub open spec fn out_of_time(&self, owner: OwnerId, now: Millis, lease: Millis) -> bool {
        exists|i: int|
            0 <= i < self.held_seq().len() && (#[trigger] self.held_seq()[i]).owner == owner
                && spent(self.held_seq()[i], now, lease)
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
            turns.waited_seq().len() == 0,
    {
        Self { slots, held: Vec::new(), waiting: Vec::new(), waited: Vec::new() }
    }

    /// Whether `owner` has a slot, now or from before. One that has keeps the
    /// time it got it, so that asking does not put off the lease, and is told
    /// no once that is spent ([`HOLD_LEASES`]). One without a slot that is told
    /// no has its place in line.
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
            final(self).waited_seq() == old(self).waited_seq(),
            old(self).holds(owner) ==> granted == !old(self).out_of_time(owner, now, lease)
                && *final(self) == *old(self),
            // Its sandbox's slot is taken: only the lapsed leave the line.
            (!old(self).holds(owner) && old(self).sits(principal)) ==> !granted
                && final(self).held_seq() == old(self).held_seq() && final(self).waiting_seq()
                == alive(old(self).waiting_seq(), now, lease),
            // Otherwise it keeps its place, or joins at the back, and gets a
            // slot exactly when fewer stand ahead of it than slots are free.
            (!old(self).holds(owner) && !old(self).sits(principal)) ==> forall|a: int|
                #[trigger] is_place(alive(old(self).waiting_seq(), now, lease), principal, a) ==> {
                    let line = alive(old(self).waiting_seq(), now, lease);
                    let turn = Turn { owner, principal, at: now, working: false, since: None };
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
            return !self.is_spent(owner, now, lease);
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
        let turn = Turn { owner, principal, at: now, working: false, since: None };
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

    /// `owner` asked at `now` and was not served ([`Self::claim`]), be it
    /// behind other sandboxes or behind an owner of its own: whether it is
    /// forgiven the wait. It is for [`FORGIVEN_LEASES`] from the first time,
    /// which no call moves ([`liveness::first_wait_stays`]).
    pub fn forgive(&mut self, owner: OwnerId, now: Millis, lease: Millis) -> (forgiven: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).held_seq() == old(self).held_seq(),
            final(self).waiting_seq() == old(self).waiting_seq(),
            keeps_waits(*old(self), *final(self)),
            final(self).first_waited(owner) == Some(
                match old(self).first_waited(owner) {
                    Some(first) => first,
                    None => now,
                },
            ),
            forgiven == (since_first(final(self).first_waited(owner)->0, now) < FORGIVEN_LEASES
                * lease.0),
    {
        let mut i: usize = 0;
        while i < self.waited.len()
            invariant
                i <= self.waited.len(),
                *self == *old(self),
                old(self).inv(),
                forall|j: int| 0 <= j < i ==> (#[trigger] self.waited@[j]).owner != owner,
            decreases self.waited.len() - i,
        {
            let waited = self.waited[i];
            if waited.owner.0 == owner.0 {
                proof {
                    first_at(*self, i as int);
                }
                return within(waited.first, now, lease);
            }
            i += 1;
        }
        let ghost before = *self;
        self.waited.push(Waited { owner, first: now });
        proof {
            let after = self.waited_seq();
            let n = before.waited_seq().len() as int;
            assert(after[n] == (Waited { owner, first: now }));
            assert forall|a: int, b: int|
                0 <= a < after.len() && 0 <= b < after.len() && a != b implies (
            #[trigger] after[a]).owner != (#[trigger] after[b]).owner by {
                if a < n {
                    assert(after[a] == before.waited@[a]);
                }
                if b < n {
                    assert(after[b] == before.waited@[b]);
                }
            }
            first_at(*self, n);
            assert(before.first_waited(owner) is None);
            assert forall|o: OwnerId| (#[trigger] before.first_waited(o)) is Some implies self.first_waited(
                o,
            ) == before.first_waited(o) by {
                let k = choose|k: int| 0 <= k < n && (#[trigger] before.waited_seq()[k]).owner == o;
                assert(after[k] == before.waited_seq()[k]);
                first_at(before, k);
                first_at(*self, k);
            }
        }
        within(now, now, lease)
    }

    /// Whether the slot `owner` holds is spent.
    fn is_spent(&self, owner: OwnerId, now: Millis, lease: Millis) -> (result: bool)
        requires
            self.inv(),
        ensures
            result == self.out_of_time(owner, now, lease),
    {
        let mut i: usize = 0;
        while i < self.held.len()
            invariant
                i <= self.held.len(),
                self.inv(),
                forall|j: int|
                    0 <= j < i && (#[trigger] self.held@[j]).owner == owner ==> !spent(
                        self.held@[j],
                        now,
                        lease,
                    ),
            decreases self.held.len() - i,
        {
            let turn = self.held[i];
            if turn.owner.0 == owner.0 && is_spent(turn, now, lease) {
                assert(self.held_seq()[i as int].owner == owner);
                return true;
            }
            i += 1;
        }
        false
    }

    /// The server starts on what `owner`'s slot holds: until
    /// [`Self::release`] or [`Self::renew`], no lease takes the slot back and
    /// [`Self::retain`] does not forget it. Whether it has one. Not one that is
    /// spent, so that work after work cannot keep it.
    pub fn work(&mut self, owner: OwnerId, now: Millis, lease: Millis) -> (held: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).waited_seq() == old(self).waited_seq(),
            final(self).waiting_seq() == old(self).waiting_seq(),
            old(self).out_of_time(owner, now, lease) ==> !held && *final(self) == *old(self),
            !old(self).out_of_time(owner, now, lease) ==> final(self).held_seq() == restamped(
                old(self).held_seq(),
                owner,
                None,
                true,
            ) && held == old(self).holds(owner),
    {
        if self.is_spent(owner, now, lease) {
            return false;
        }
        self.restamp(owner, None, true)
    }

    /// `owner`, a holder, has got further at `now`: its slot is as if got now,
    /// for a lease more, and the server is no longer at work on it. Whether it
    /// has one.
    pub fn renew(&mut self, owner: OwnerId, now: Millis) -> (held: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).waited_seq() == old(self).waited_seq(),
            final(self).waiting_seq() == old(self).waiting_seq(),
            final(self).held_seq() == restamped(old(self).held_seq(), owner, Some(now), false),
            held == old(self).holds(owner),
    {
        self.restamp(owner, Some(now), false)
    }

    fn restamp(&mut self, owner: OwnerId, at: Option<Millis>, working: bool) -> (held: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).waited_seq() == old(self).waited_seq(),
            final(self).waiting_seq() == old(self).waiting_seq(),
            final(self).held_seq() == restamped(old(self).held_seq(), owner, at, working),
            held == old(self).holds(owner),
    {
        let ghost before = self.held@;
        let mut i: usize = 0;
        while i < self.held.len()
            invariant
                i <= self.held.len(),
                *self == *old(self),
                old(self).inv(),
                before == self.held@,
                one_owner(before),
                forall|j: int| 0 <= j < i ==> (#[trigger] before[j]).owner != owner,
            decreases self.held.len() - i,
        {
            let turn = self.held[i];
            if turn.owner.0 == owner.0 {
                let stamped = match at {
                    Some(now) => now,
                    None => turn.at,
                };
                let since = match (turn.since, at) {
                    (None, Some(now)) => Some(now),
                    _ => turn.since,
                };
                self.held.set(
                    i,
                    Turn {
                        owner: turn.owner,
                        principal: turn.principal,
                        at: stamped,
                        working,
                        since,
                    },
                );
                proof {
                    let after = self.held@;
                    let want = restamped(before, owner, at, working);
                    assert forall|j: int| 0 <= j < before.len() implies (
                    #[trigger] after[j]) == want[j] && after[j].owner == before[j].owner
                        && after[j].principal == before[j].principal by {
                        if j != i {
                            assert(before[j].owner != before[i as int].owner);
                        }
                    }
                    assert(after =~= want);
                    assert(before[i as int].owner == owner);
                }
                return true;
            }
            i += 1;
        }
        assert(before =~= restamped(before, owner, at, working));
        false
    }

    /// `owner` is done: its slot, or its place, is free.
    pub fn release(&mut self, owner: OwnerId)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).waited_seq() == old(self).waited_seq(),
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

    /// The holders that have had a slot for a `lease` or more, and those whose
    /// slot is spent, without those the server is at work on.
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
                0 <= i < self.held_seq().len() && !(#[trigger] self.held_seq()[i]).working
                    && (!recent(self.held_seq()[i], now, lease) || spent(
                    self.held_seq()[i],
                    now,
                    lease,
                )) ==> old_holders@.contains(
                    self.held_seq()[i].owner,
                ),
    {
        let mut found: Vec<OwnerId> = Vec::new();
        let mut i: usize = 0;
        while i < self.held.len()
            invariant
                i <= self.held.len(),
                forall|k: int|
                    0 <= k < found@.len() ==> self.overdue(#[trigger] found@[k], now, lease),
                forall|j: int|
                    0 <= j < i && !(#[trigger] self.held@[j]).working && (!recent(
                        self.held@[j],
                        now,
                        lease,
                    ) || spent(self.held@[j], now, lease)) ==> found@.contains(self.held@[j].owner),
            decreases self.held.len() - i,
        {
            let turn = self.held[i];
            if !turn.working && (!is_recent(turn, now, lease) || is_spent(turn, now, lease)) {
                let ghost was = found@;
                found.push(turn.owner);
                proof {
                    assert(found@[was.len() as int] == turn.owner);
                    assert forall|j: int|
                        0 <= j <= i && !(#[trigger] self.held@[j]).working && (!recent(
                            self.held@[j],
                            now,
                            lease,
                        ) || spent(self.held@[j], now, lease)) implies found@.contains(self.held@[j].owner) by {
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

    /// Forget those `keep` says no to, but for the holders the server is at
    /// work on.
    pub fn retain<F: Fn(&OwnerId) -> bool>(&mut self, keep: F)
        requires
            old(self).inv(),
            forall|o: OwnerId| #[trigger] call_requires(keep, (&o,)),
        ensures
            final(self).inv(),
            final(self).cap() == old(self).cap(),
            final(self).waited_seq() == old(self).waited_seq(),
            final(self).free() >= old(self).free(),
            forall|i: int|
                0 <= i < final(self).held_seq().len() ==> (
                #[trigger] final(self).held_seq()[i]).working || call_ensures(
                    keep,
                    (&final(self).held_seq()[i].owner,),
                    true,
                ),
            // Nothing the server is at work on loses its slot.
            forall|i: int|
                0 <= i < old(self).held_seq().len() && (
                #[trigger] old(self).held_seq()[i]).working ==> final(self).holds(
                    old(self).held_seq()[i].owner,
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
        let kept = or_working(&self.held, &held_marks);
        self.held = sieve(&self.held, &kept);
        self.waiting = sieve(&self.waiting, &line_marks);
        proof {
            picked_facts(held, kept@);
            picked_facts(line, line_marks@);
            still_apart(held, line, self.held@, self.waiting@);
            assert forall|i: int| 0 <= i < self.held@.len() implies (
            #[trigger] self.held@[i]).working || call_ensures(keep, (&self.held@[i].owner,), true) by {
                assert(from_source(held, kept@, i, self.held@[i]));
                let s = choose|s: int|
                    i <= s < held.len() && kept@[s] && #[trigger] held[s] == self.held@[i];
                assert(call_ensures(keep, (&held[s].owner,), held_marks@[s]));
            }
            assert forall|i: int| 0 <= i < held.len() && (#[trigger] held[i]).working implies owns_one(
                self.held@,
                held[i].owner,
            ) by {
                assert(kept@[i]);
                let j = survivor(held, kept@, i);
                assert(self.held@[j].owner == held[i].owner);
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

/// The first wait at `i` is the one its owner has.
proof fn first_at(turns: Turns, i: int)
    requires
        turns.inv(),
        0 <= i < turns.waited_seq().len(),
    ensures
        turns.first_waited(turns.waited_seq()[i].owner) == Some(turns.waited_seq()[i].first),
{
    let s = turns.waited_seq();
    let owner = s[i].owner;
    let k = choose|k: int| 0 <= k < s.len() && (#[trigger] s[k]).owner == owner;
    assert(0 <= k < s.len() && s[k].owner == owner);
    assert(k == i);
}

/// Whether `now` is within [`FORGIVEN_LEASES`] of `first`.
fn within(first: Millis, now: Millis, lease: Millis) -> (result: bool)
    ensures
        result == (since_first(first, now) < FORGIVEN_LEASES * lease.0),
{
    now.0.saturating_sub(first.0) / FORGIVEN_LEASES < lease.0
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
