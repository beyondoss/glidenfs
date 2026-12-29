//! What State keeps of the objects it no longer holds, in memory that does not
//! grow with their number: a bucket per hash of the object. Objects that share
//! a bucket answer for each other, always with more than they had, never less.

use alloc::vec;
use alloc::vec::Vec;
use core::hash::{Hash, Hasher};
use glidenfs_kernels::change::later;

/// FNV-1a: an object is named by the server, so no client chooses its bucket.
struct Fnv(u64);

impl Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

/// A table's written buckets: each one's place and value.
pub(crate) type Sparse = Vec<(usize, u64)>;

/// Buckets that share a bit of [`Forgotten::reached`].
const GROUP: usize = 64;
/// Bits of one word of [`Forgotten::reached`].
const WORD: usize = 64;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Forgotten {
    /// The highest change value anything given up from each bucket had; 0 is
    /// none, so a bucket nothing reached is never written and costs no memory.
    floors: Vec<u64>,
    /// When a name last went from anything in each bucket, as State counts
    /// names removed; 0 is never, and as cheap as an unwritten floor.
    unnamed: Vec<u64>,
    /// A bit for each [`GROUP`] of buckets either table ever wrote.
    /// [`Forgotten::written`] reads those alone: a handover asks it of every
    /// volume while no client is served, and reading both tables whole was
    /// 300 us a volume.
    reached: Vec<u64>,
}

impl Forgotten {
    /// The buckets ever written, of both.
    pub(crate) fn written(&self) -> (Sparse, Sparse) {
        let groups = self.reached.iter().enumerate().flat_map(|(word, &bits)| {
            (0..WORD)
                .filter(move |bit| bits & (1 << bit) != 0)
                .map(move |bit| word.saturating_mul(WORD).saturating_add(bit))
        });
        let groups: Vec<usize> = groups.collect();
        let set = |all: &[u64]| {
            let read = groups.iter().flat_map(|&group| {
                let from = group.saturating_mul(GROUP);
                let buckets = all.iter().skip(from).take(GROUP);
                (from..).zip(buckets.copied())
            });
            read.filter(|&(_, n)| n != 0).collect()
        };
        (set(&self.floors), set(&self.unnamed))
    }

    /// Put [`Forgotten::written`] into an empty one; `None` for a bucket there
    /// is not.
    pub(crate) fn restore(
        &mut self,
        floors: &[(usize, u64)],
        unnamed: &[(usize, u64)],
    ) -> Option<()> {
        for &(at, n) in floors {
            *self.floors.get_mut(at)? = n;
            self.reach(at);
        }
        for &(at, n) in unnamed {
            *self.unnamed.get_mut(at)? = n;
            self.reach(at);
        }
        Some(())
    }

    pub fn new(buckets: usize) -> Self {
        Self {
            floors: vec![0; buckets.max(1)],
            unnamed: vec![0; buckets.max(1)],
            reached: vec![0; buckets.max(1).div_ceil(GROUP).div_ceil(WORD)],
        }
    }

    fn reach(&mut self, at: usize) {
        let group = at / GROUP;
        if let Some(bits) = self.reached.get_mut(group / WORD) {
            *bits |= 1 << (group % WORD);
        }
    }

    fn bucket<O: Hash>(&self, object: &O) -> usize {
        let mut hasher = Fnv(0xcbf2_9ce4_8422_2325);
        object.hash(&mut hasher);
        let buckets = u64::try_from(self.floors.len()).unwrap_or(u64::MAX);
        usize::try_from(hasher.finish().checked_rem(buckets).unwrap_or(0)).unwrap_or_default()
    }

    /// The change value of an object State does not hold (RFC 8881 §5.8.1.4):
    /// never below one it had, and `seed` if nothing near it was ever changed.
    pub fn change_of<O: Hash>(&self, object: &O, seed: u64) -> u64 {
        let floor = self.floors.get(self.bucket(object)).copied();
        later(seed, floor.unwrap_or_default())
    }

    /// `object` leaves the table with the value `change`.
    pub fn given_up<O: Hash>(&mut self, object: &O, change: u64, seed: u64) {
        let at = self.bucket(object);
        if change > seed
            && let Some(floor) = self.floors.get_mut(at)
        {
            *floor = later(*floor, change);
            self.reach(at);
        }
    }

    /// A name of `object` went, at `now`.
    pub fn unnamed_at<O: Hash>(&mut self, object: &O, now: u64) {
        let at = self.bucket(object);
        if let Some(stamp) = self.unnamed.get_mut(at) {
            *stamp = later(*stamp, now);
            self.reach(at);
        }
    }

    /// Whether a name of `object`, or of another in its bucket, may have gone
    /// after `stamp` was taken.
    pub fn unnamed_since<O: Hash>(&self, object: &O, stamp: u64) -> bool {
        let at = self.bucket(object);
        self.unnamed.get(at).is_some_and(|went| *went > stamp)
    }

    /// With no stamp under way, none is left to compare against.
    #[cfg(test)]
    pub fn settle(&mut self) {
        self.unnamed.fill(0);
    }

    /// Where no property reads change values.
    #[cfg(test)]
    pub fn clear(&mut self) {
        self.floors.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a successor is sent is all that was written, wherever its bucket
    /// lies: `written` reads only the groups it marked.
    #[test]
    fn what_is_carried_is_every_bucket_written() {
        let buckets = 1 << 16;
        let mut all = Forgotten::new(buckets);
        for object in 0..2_000_u64 {
            all.given_up(&object, object + 1, 0);
            all.unnamed_at(&(object * 7), object + 1);
        }
        let whole = |table: &[u64]| {
            let written = table.iter().copied().enumerate().filter(|&(_, n)| n != 0);
            written.collect::<Sparse>()
        };
        let (floors, unnamed) = all.written();
        assert_eq!(
            (&floors, &unnamed),
            (&whole(&all.floors), &whole(&all.unnamed))
        );
        let mut taken = Forgotten::new(buckets);
        assert_eq!(taken.restore(&floors, &unnamed), Some(()));
        assert_eq!(taken, all);
    }
}
