//! Reservations and the requests waiting for them, both indexed by the thing
//! reserved. A step that frees something looks only at those waiting for it.

use crate::types::{ClientId, Key, Types};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Something a request can reserve or wait for.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Resource<T: Types> {
    /// A file or directory.
    Object(T::Object),
    /// The end of the file's running flush. Waited for, never held.
    Flush(T::Object),
    /// The client's record being written. Waited for, never held.
    Record(ClientId),
    /// A second lock, which the design does not have.
    #[cfg(feature = "mut_two_lock_orders")]
    Book,
}

/// How one request wants one resource.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Claim<T: Types> {
    pub resource: Resource<T>,
    pub exclusive: bool,
    /// An OPEN's share access and deny, which also conflict with each other.
    pub share: Option<(u32, u32)>,
}

impl<T: Types> Claim<T> {
    pub(crate) fn shared(resource: Resource<T>) -> Self {
        Self {
            resource,
            exclusive: false,
            share: None,
        }
    }

    pub(crate) fn exclusive(resource: Resource<T>) -> Self {
        Self {
            resource,
            exclusive: true,
            share: None,
        }
    }

    /// RFC 8881 9.7: "the current file_state used in the algorithm includes
    /// bits that reflect all current opens". An OPEN that is running counts.
    pub(crate) fn clashes(self, other: Claim<T>) -> bool {
        let shares = match (self.share, other.share) {
            #[cfg(not(feature = "mut_no_pending_share"))]
            (Some((a, d)), Some((oa, od))) => a & od != 0 || d & oa != 0,
            _ => false,
        };
        self.resource == other.resource && (self.exclusive || other.exclusive || shares)
    }
}

type Entry<T> = Vec<(Key, Claim<T>)>;

/// Who holds what, and who waits for what, oldest first.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Reservations<T: Types> {
    held: BTreeMap<Resource<T>, Entry<T>>,
    queued: BTreeMap<Resource<T>, Entry<T>>,
}

impl<T: Types> Default for Reservations<T> {
    fn default() -> Self {
        Self {
            held: BTreeMap::new(),
            queued: BTreeMap::new(),
        }
    }
}

fn drop_key<T: Types>(
    table: &mut BTreeMap<Resource<T>, Entry<T>>,
    resource: Resource<T>,
    key: Key,
) {
    if let Some(entry) = table.get_mut(&resource) {
        entry.retain(|(k, _)| *k != key);
        if entry.is_empty() {
            table.remove(&resource);
        }
    }
}

impl<T: Types> Reservations<T> {
    /// Whether nothing held, and nothing wanted by an older waiter, clashes.
    fn free(&self, key: Key, claim: Claim<T>) -> bool {
        let clashes = |(k, c): &(Key, Claim<T>)| *k != key && claim.clashes(*c);
        let held = self.held.get(&claim.resource);
        let older = self
            .queued
            .get(&claim.resource)
            .into_iter()
            .flatten()
            .take_while(|(k, _)| *k != key);
        !held.into_iter().flatten().any(clashes) && !older.into_iter().any(clashes)
    }

    /// R3: every claim at once, or none. A refused request joins the queue of
    /// everything it wants, keeping the place it already has. On success
    /// returns the waiters that may now move.
    pub(crate) fn acquire(&mut self, key: Key, claims: &[Claim<T>]) -> Option<Vec<Key>> {
        if !claims.iter().all(|c| self.free(key, *c)) {
            for claim in claims {
                self.wait(key, *claim);
            }
            // Faulty: keep what can be had and wait for the rest.
            #[cfg(feature = "mut_reserve_two_steps")]
            for claim in claims {
                if self.free(key, *claim) {
                    let held = self.held.entry(claim.resource).or_default();
                    if !held.iter().any(|(k, _)| *k == key) {
                        held.push((key, *claim));
                    }
                }
            }
            return None;
        }
        let mut woken = Vec::new();
        for claim in claims {
            drop_key(&mut self.queued, claim.resource, key);
            woken.extend(self.waiters(claim.resource));
            #[cfg(feature = "mut_reserve_two_steps")]
            drop_key(&mut self.held, claim.resource, key);
            self.held
                .entry(claim.resource)
                .or_default()
                .push((key, *claim));
        }
        Some(woken)
    }

    /// Whether `key` holds or waits for anything.
    #[cfg(test)]
    pub(crate) fn mentions(&self, key: Key) -> bool {
        let entries = self.held.values().chain(self.queued.values());
        entries.flatten().any(|(k, _)| *k == key)
    }

    /// Who holds `resource`.
    pub(crate) fn holders(&self, resource: Resource<T>) -> impl Iterator<Item = (Key, Claim<T>)> {
        self.held.get(&resource).into_iter().flatten().copied()
    }

    /// Whether anyone holds or waits for `resource`.
    pub(crate) fn wanted(&self, resource: Resource<T>) -> bool {
        self.held.contains_key(&resource) || self.queued.contains_key(&resource)
    }

    /// Join a queue, or keep the place already held in it.
    pub(crate) fn wait(&mut self, key: Key, claim: Claim<T>) {
        let queue = self.queued.entry(claim.resource).or_default();
        if !queue.iter().any(|(k, _)| *k == key) {
            queue.push((key, claim));
        }
    }

    /// Give up what `key` holds of `claims`. Returns the waiters that may move.
    pub(crate) fn release(&mut self, key: Key, claims: &[Claim<T>]) -> Vec<Key> {
        let mut woken = Vec::new();
        for claim in claims {
            drop_key(&mut self.held, claim.resource, key);
            woken.extend(self.waiters(claim.resource));
        }
        woken
    }

    /// Leave every queue in `claims`. Returns the waiters behind.
    pub(crate) fn leave(&mut self, key: Key, claims: &[Claim<T>]) -> Vec<Key> {
        let mut woken = Vec::new();
        for claim in claims {
            drop_key(&mut self.queued, claim.resource, key);
            woken.extend(self.waiters(claim.resource));
        }
        woken
    }

    /// Everyone waiting for `resource`, oldest first.
    pub(crate) fn waiters(&self, resource: Resource<T>) -> impl Iterator<Item = Key> {
        self.queued
            .get(&resource)
            .into_iter()
            .flatten()
            .map(|(k, _)| *k)
    }

    /// Every waiting request. Used once, when the export is fenced.
    pub(crate) fn everyone(&self) -> Vec<Key> {
        self.queued.values().flatten().map(|(k, _)| *k).collect()
    }

    /// No two holders of one resource clash.
    #[cfg(test)]
    pub(crate) fn consistent(&self) -> bool {
        self.held.values().all(|entry| {
            entry
                .iter()
                .all(|(k, a)| entry.iter().all(|(j, b)| k == j || !a.clashes(*b)))
        })
    }

    #[cfg(test)]
    pub(crate) fn idle(&self) -> bool {
        self.held.is_empty() && self.queued.is_empty()
    }
}
