//! What the mount knows of its programs' locks besides the ranges: which
//! process took them, for `F_GETLK`, and who waits for whom, for `EDEADLK`.
//! Another sandbox's locks come with neither, as on the Linux NFS client.
//! Memory only: a successor hears the waits again as they are retried, and
//! says pid 0 for a lock taken before it.
use crate::nfs::{LockOwner, Locks, Range};
use glidenfs_kernels::{ownership::NodeId, range::conflicts};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Of what owners other than `owner` hold, what is in the way of `asked`,
/// lowest first. An owner's locks of one kind that touch are one lock
/// (`fs/locks.c`, `posix_lock_inode`), however they were taken.
pub(super) fn in_the_way(
    held: Vec<Locks>,
    owner: LockOwner,
    asked: Range,
) -> Vec<(LockOwner, Range)> {
    let mut theirs: BTreeMap<(LockOwner, bool), Vec<Range>> = BTreeMap::new();
    for locks in held.into_iter().filter(|locks| locks.owner != owner) {
        for range in locks.held {
            theirs
                .entry((locks.owner, range.write))
                .or_default()
                .push(range);
        }
    }
    let mut found = Vec::new();
    for ((owner, _), mut ranges) in theirs {
        ranges.sort_by_key(|range| range.lo);
        let mut joined: Vec<Range> = Vec::new();
        for range in ranges {
            match joined.last_mut() {
                Some(last) if range.lo <= last.hi.saturating_add(1) => {
                    last.hi = last.hi.max(range.hi);
                }
                _ => joined.push(range),
            }
        }
        let conflicting = joined.into_iter().filter(|held| conflicts(*held, asked));
        found.extend(conflicting.map(|held| (owner, held)));
    }
    found.sort_by_key(|(owner, range)| (range.lo, *owner));
    found
}

/// A lock a program waits for.
#[derive(Clone, Debug)]
pub(super) struct Want {
    pub(super) owner: LockOwner,
    pub(super) node: NodeId,
    /// The server's handle of the node's file, empty if it has none: kept so
    /// that looking at a wait again asks the owner nothing.
    pub(super) handle: Vec<u8>,
    pub(super) range: Range,
}

/// The mount's lock holders and waiters.
#[derive(Default)]
pub(super) struct Programs {
    /// The process that last locked, by open and owner.
    pids: HashMap<(u64, LockOwner), u32>,
    /// What each waiting request wants, by its number.
    waits: HashMap<u64, Want>,
}

impl Programs {
    /// `owner` of process `pid` was given a lock through `open`.
    pub(super) fn locked(&mut self, open: u64, owner: LockOwner, pid: u32) {
        self.pids.insert((open, owner), pid);
    }

    /// `open` is gone, and its locks with it.
    pub(super) fn closed(&mut self, open: u64) {
        self.pids.retain(|(of, _), _| *of != open);
    }

    /// The process of `owner`, or 0 if not known.
    pub(super) fn pid(&self, owner: LockOwner) -> u32 {
        let mut known = self.pids.iter();
        known
            .find(|((_, of), _)| *of == owner)
            .map_or(0, |(_, pid)| *pid)
    }

    /// Request `unique` is over.
    pub(super) fn done(&mut self, unique: u64) {
        self.waits.remove(&unique);
    }

    /// Record that request `unique` waits for `want`, unless that would close
    /// a circle of owners each waiting for the next (`fs/locks.c`,
    /// `posix_locks_deadlock`). `holders` says whose locks are in the way of
    /// a wish now, so a wait that was since granted leads nowhere.
    pub(super) fn wait(
        &mut self,
        unique: u64,
        want: Want,
        holders: impl Fn(&Want) -> Vec<LockOwner>,
    ) -> bool {
        self.waits.remove(&unique);
        let mut next = holders(&want);
        let mut seen = HashSet::new();
        while let Some(holder) = next.pop() {
            if holder == want.owner {
                return false;
            }
            if seen.insert(holder) {
                let theirs = self.waits.values().filter(|w| w.owner == holder);
                next.extend(theirs.flat_map(&holders));
            }
        }
        self.waits.insert(unique, want);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree;

    fn span(lo: u64, hi: u64, write: bool) -> Range {
        Range { lo, hi, write }
    }

    fn locks(owner: u64, held: &[Range]) -> Locks {
        Locks {
            owner: LockOwner(owner),
            state: crate::nfs::LockState::Server(Default::default()),
            held: held.to_vec(),
        }
    }

    #[test]
    fn the_lock_named_is_the_lowest_and_touching_ones_of_a_kind_are_one() {
        let held = vec![
            locks(1, &[span(10, 14, true), span(5, 9, false)]),
            locks(1, &[span(15, 17, true)]),
        ];
        let all = span(0, u64::MAX, true);
        let named = in_the_way(held, LockOwner(2), all);
        let one = LockOwner(1);
        assert_eq!(named, [(one, span(5, 9, false)), (one, span(10, 17, true))]);
    }

    /// Owner 1 holds byte 1, owner 2 byte 2, owner 3 byte 3.
    fn holders(want: &Want) -> Vec<LockOwner> {
        let held = (1..=3).filter(|at| want.range.lo == *at && want.owner != LockOwner(*at));
        held.map(LockOwner).collect()
    }

    #[test]
    fn the_wait_that_closes_a_circle_is_refused() {
        let want = |owner, at| Want {
            owner: LockOwner(owner),
            node: tree::ROOT,
            handle: Vec::new(),
            range: span(at, at, true),
        };
        let mut programs = Programs::default();
        assert!(programs.wait(10, want(1, 2), holders));
        assert!(programs.wait(11, want(2, 3), holders));
        // Asked again, as a parked call is.
        assert!(programs.wait(10, want(1, 2), holders));
        assert!(!programs.wait(12, want(3, 1), holders));
        programs.done(11);
        assert!(programs.wait(12, want(3, 1), holders));
    }
}
