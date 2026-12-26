//! The partial NAMES the export holds after a restart. A log's names are kept
//! until its last page, and every owner of every sandbox sends its own, so how
//! many are kept at once is bounded here: [`NAMES_HELD`] in all, one for each
//! sandbox, each for a lease at most. A first page past that is told to wait,
//! with nothing taken; a later page is never refused, so whoever is let in can
//! finish.
use super::replay::{NAME_BYTES, NameChange};
use glidenfs_kernels::{
    admission::Principal,
    ownership::{Millis, OwnerId},
};
use glidenfs_wire::owner as wire;
use std::collections::HashMap;

/// The most partial NAMES held at once. A sandbox has one, so that it takes
/// this many of them together to make the others wait.
pub(crate) const NAMES_HELD: usize = 8;

/// What an entry holds beside its name, generously.
const ENTRY_BYTES: u64 = 256;

const _: () = assert!(size_of::<NameChange>() <= 128);
/// All that is held fits in a quarter of the least `memory.max` the server
/// takes (1 GiB, ARCHITECTURE.md "What the launcher must give").
const _: () = assert!(
    NAMES_HELD as u64 * (NAME_BYTES + wire::NAME_ENTRIES as u64 * ENTRY_BYTES) <= 256 << 20
);

/// Who holds one, and since when.
#[derive(Default)]
pub(super) struct Held(HashMap<OwnerId, (Principal, Millis)>);

impl Held {
    /// Whether `owner` may hold its pages. One that does keeps the time it
    /// began, so that no page puts off the lease.
    pub(super) fn claim(&mut self, owner: OwnerId, principal: &Principal, now: Millis) -> bool {
        if self.0.contains_key(&owner) {
            return true;
        }
        if self.0.len() >= NAMES_HELD || self.0.values().any(|(held, _)| held == principal) {
            return false;
        }
        self.0.insert(owner, (principal.clone(), now));
        true
    }

    pub(super) fn release(&mut self, owner: OwnerId) {
        self.0.remove(&owner);
    }

    /// Those held for a `lease` or more.
    pub(super) fn stale(&self, now: Millis, lease: Millis) -> Vec<OwnerId> {
        let old = self
            .0
            .iter()
            .filter(|(_, (_, since))| now.0.saturating_sub(since.0) >= lease.0);
        old.map(|(owner, _)| *owner).collect()
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&OwnerId) -> bool) {
        self.0.retain(|owner, _| keep(owner));
    }
}
