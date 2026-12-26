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
//! leases of being first. `tests/turns_model.rs` runs these functions and
//! checks the bound. Not proven in Verus.
use alloc::vec::Vec;

use crate::ownership::{Millis, OwnerId, Principal};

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

impl Turns {
    /// `slots` slots, all free.
    #[must_use]
    pub const fn new(slots: usize) -> Self {
        Self {
            slots,
            held: Vec::new(),
            waiting: Vec::new(),
        }
    }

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

    /// Whether `owner` has a slot, now or from before. One that has keeps the
    /// time it got it, so that asking does not put off the lease. One told no
    /// has its place in line.
    pub fn claim(
        &mut self,
        owner: OwnerId,
        principal: Principal,
        now: Millis,
        lease: Millis,
    ) -> bool {
        if self.held.iter().any(|turn| turn.owner == owner) {
            return true;
        }
        self.waiting
            .retain(|turn| now.0.saturating_sub(turn.at.0) < lease.0);
        // Its sandbox's slot is taken: it gets in line once that one is free.
        if self.held.iter().any(|turn| turn.principal == principal) {
            return false;
        }
        let turn = Turn {
            owner,
            principal,
            at: now,
        };
        let place = self.waiting.iter().position(|t| t.principal == principal);
        let ahead = place.unwrap_or(self.waiting.len());
        match self.waiting.get_mut(ahead) {
            Some(kept) => *kept = turn,
            None => self.waiting.push(turn),
        }
        // Every free slot is spoken for by those ahead.
        if ahead >= self.slots.saturating_sub(self.held.len()) {
            return false;
        }
        self.waiting.remove(ahead);
        self.held.push(turn);
        true
    }

    /// `owner` is done: its slot, or its place, is free.
    pub fn release(&mut self, owner: OwnerId) {
        self.retain(|held| *held != owner);
    }

    /// The holders that have had a slot for a `lease` or more.
    #[must_use]
    pub fn stale(&self, now: Millis, lease: Millis) -> Vec<OwnerId> {
        let old = self
            .held
            .iter()
            .filter(|turn| now.0.saturating_sub(turn.at.0) >= lease.0);
        old.map(|turn| turn.owner).collect()
    }

    /// Forget those `keep` says no to.
    pub fn retain(&mut self, mut keep: impl FnMut(&OwnerId) -> bool) {
        self.held.retain(|turn| keep(&turn.owner));
        self.waiting.retain(|turn| keep(&turn.owner));
    }
}
