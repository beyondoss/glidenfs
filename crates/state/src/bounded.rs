//! R5: the collection state tables use. It has a count limit, a byte limit, a
//! share per principal and a count of refusals. `collections.sh` is the check
//! that state code declares no other collection without listing its bound.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::RangeInclusive;
use glidenfs_kernels::admission::Principal;

/// The limits a collection is built with. There is no way to build one without.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Limit {
    /// Most entries.
    pub count: usize,
    /// Most bytes, as the values report them.
    pub bytes: usize,
    /// Most entries one principal may hold.
    pub share: usize,
}

/// A value's size, and what it can be looked up by. Neither may change while
/// the value is in a collection.
pub trait Weigh {
    /// A secondary key.
    type By: Clone + Ord;
    /// Bytes charged for this value.
    fn weight(&self) -> usize;
    /// The secondary keys it is found under.
    fn by(&self) -> [Option<Self::By>; 2] {
        [None, None]
    }
}

/// An insert was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Full;

/// A keyed table inside its limits.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Bounded<K, V: Weigh> {
    entries: BTreeMap<K, (Principal, V)>,
    /// Every entry's secondary keys. `None` sorts before every key, so a
    /// range starts at its `By`. At most two per entry.
    index: BTreeSet<(V::By, Option<K>)>,
    limit: Limit,
    bytes: usize,
    /// Entries and charges per principal. A principal with none is absent.
    held: Vec<(Principal, usize)>,
    /// Entries charged for and not yet inserted.
    charged: usize,
    refused: u32,
}

impl<K: Copy + Ord, V: Weigh> Bounded<K, V> {
    /// An empty collection.
    pub fn new(limit: Limit) -> Self {
        Self {
            entries: BTreeMap::new(),
            index: BTreeSet::new(),
            limit,
            bytes: 0,
            held: Vec::new(),
            charged: 0,
            refused: 0,
        }
    }

    /// How many entries it has.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many entries and charges `principal` holds.
    pub fn held(&self, principal: &Principal) -> usize {
        self.held
            .iter()
            .find(|(p, _)| p == principal)
            .map_or(0, |(_, n)| *n)
    }

    /// Take room for one entry of `bytes` before anything is done that will
    /// need it.
    pub fn charge(&mut self, principal: &Principal, bytes: usize) -> Result<(), Full> {
        if !self.fits(principal, 1, bytes) {
            self.refused = self.refused.saturating_add(1);
            return Err(Full);
        }
        self.charged = self.charged.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
        match self.held.iter_mut().find(|(p, _)| p == principal) {
            Some((_, n)) => *n = n.saturating_add(1),
            None => self.held.push((principal.clone(), 1)),
        }
        Ok(())
    }

    /// Whether `principal` may add `count` entries of `bytes` in all.
    pub fn fits(&self, principal: &Principal, count: usize, bytes: usize) -> bool {
        let entries = self.entries.len().saturating_add(self.charged);
        entries.saturating_add(count) <= self.limit.count
            && self.held(principal).saturating_add(count) <= self.limit.share
            && self.bytes.saturating_add(bytes) <= self.limit.bytes
    }

    /// Whether one entry of `bytes` would fit once the entries at `gone`
    /// were removed.
    pub fn fits_without(
        &self,
        principal: &Principal,
        bytes: usize,
        gone: impl IntoIterator<Item = K>,
    ) -> bool {
        let (mut count, mut own, mut freed) = (0, 0, 0);
        for (holder, value) in gone.into_iter().filter_map(|k| self.entries.get(&k)) {
            count = usize::saturating_add(count, 1);
            own = usize::saturating_add(own, usize::from(holder == principal));
            freed = usize::saturating_add(freed, value.weight());
        }
        let entries = self
            .entries
            .len()
            .saturating_add(self.charged)
            .saturating_sub(count);
        entries < self.limit.count
            && self.held(principal).saturating_sub(own) < self.limit.share
            && self.bytes.saturating_sub(freed).saturating_add(bytes) <= self.limit.bytes
    }

    /// Give a charge back unused.
    pub fn refund(&mut self, principal: &Principal, bytes: usize) {
        self.charged = self.charged.saturating_sub(1);
        self.release(principal, bytes);
    }

    fn release(&mut self, principal: &Principal, bytes: usize) {
        self.bytes = self.bytes.saturating_sub(bytes);
        if let Some(at) = self.held.iter().position(|(p, _)| p == principal) {
            let empty = self.held.get_mut(at).is_some_and(|(_, n)| {
                *n = n.saturating_sub(1);
                *n == 0
            });
            if empty {
                self.held.drain(at..=at);
            }
        }
    }

    /// Add, or replace the value at `key` with one of the same weight.
    pub fn insert(&mut self, key: K, principal: &Principal, value: V) -> Result<(), Full> {
        if let Some((_, old)) = self.entries.get_mut(&key) {
            *old = value;
            return Ok(());
        }
        self.charge(principal, value.weight())?;
        self.charged = self.charged.saturating_sub(1);
        for by in value.by().into_iter().flatten() {
            self.index.insert((by, Some(key)));
        }
        self.entries.insert(key, (principal.clone(), value));
        Ok(())
    }

    /// The value at `key`.
    pub fn get(&self, key: K) -> Option<&V> {
        self.entries.get(&key).map(|(_, v)| v)
    }

    /// The principal charged for `key`.
    pub fn owner(&self, key: K) -> Option<&Principal> {
        self.entries.get(&key).map(|(p, _)| p)
    }

    /// The value at `key`, to change in place.
    pub fn get_mut(&mut self, key: K) -> Option<&mut V> {
        self.entries.get_mut(&key).map(|(_, v)| v)
    }

    /// Take the value at `key` out.
    pub fn remove(&mut self, key: K) -> Option<V> {
        let (principal, value) = self.entries.remove(&key)?;
        self.release(&principal, value.weight());
        for by in value.by().into_iter().flatten() {
            self.index.remove(&(by, Some(key)));
        }
        Some(value)
    }

    /// Change the value at `key` into one that weighs no more and is found
    /// under the same keys, giving the difference back.
    pub fn shrink(&mut self, key: K, change: impl FnOnce(&mut V)) {
        let Some((_, value)) = self.entries.get_mut(&key) else {
            return;
        };
        let before = value.weight();
        change(value);
        self.bytes = self
            .bytes
            .saturating_sub(before.saturating_sub(value.weight()));
    }

    /// Every entry with a key in `keys`, in key order.
    pub fn range(&self, keys: RangeInclusive<K>) -> impl DoubleEndedIterator<Item = (K, &V)> {
        self.entries.range(keys).map(|(k, (_, v))| (*k, v))
    }

    /// The keys found under `by`, in key order.
    pub fn by<'a>(&'a self, by: &'a V::By) -> impl Iterator<Item = K> + 'a {
        self.index
            .range((by.clone(), None)..)
            .take_while(move |(b, _)| b == by)
            .filter_map(|(_, k)| *k)
    }

    /// The secondary keys from `start` on, with their keys, in order.
    pub fn from<'a>(&'a self, start: V::By) -> impl Iterator<Item = (&'a V::By, K)> + 'a {
        self.index
            .range((start, None)..)
            .filter_map(|(b, k)| Some((b, (*k)?)))
    }

    /// Every entry, in key order.
    pub fn iter(&self) -> impl Iterator<Item = (K, &V)> {
        self.entries.iter().map(|(k, (_, v))| (*k, v))
    }

    /// Change how many entries fit. A test shrinks a table it was not built
    /// with.
    #[cfg(feature = "test-util")]
    pub(crate) fn set_count(&mut self, count: usize) {
        self.limit.count = count;
        self.limit.share = count;
    }

    /// Whether the collection is inside its limits.
    pub fn within(&self) -> bool {
        self.entries.len() <= self.limit.count
            && self.bytes <= self.limit.bytes
            && self.held.iter().all(|(_, n)| *n <= self.limit.share)
            && self.index.len()
                == self
                    .entries
                    .values()
                    .map(|(_, v)| v.by().into_iter().flatten().count())
                    .sum::<usize>()
    }

    /// Bytes charged.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Bytes still to be had.
    pub fn free_bytes(&self) -> usize {
        self.limit.bytes.saturating_sub(self.bytes)
    }
}
