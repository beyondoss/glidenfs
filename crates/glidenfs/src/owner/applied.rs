//! What one owner's log has made that it may still name by its own ids, the
//! batch of name changes since its mark, and what a repeat after a restart
//! knows. Held in memory: a restart is answered by the holder sending its
//! names again (`replay`).
use super::replay::{Expect, Kind, Names};
use crate::{core::ObjectId, status::DQUOT, xdr::Result};
use glidenfs_kernels::ownership::{
    CAP_ENTRIES, GrantId,
    redo::{Replay, Touch, batch_end},
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

/// What the names a holder sent say of its log.
pub(crate) struct Recovery {
    /// Where the repeat starts.
    pub from: Replay,
    /// By place in the log: the ids a name had before an entry takes it.
    pub expects: HashMap<u64, Expect>,
    /// Ids with no name left and none kept: what is said of them is skipped.
    pub gone: HashSet<u64>,
    /// What each id of the log was made as.
    pub kinds: HashMap<u64, Kind>,
}

/// An open, or the locks of a lock-owner under one, as ADOPT named them under
/// a grant.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Handed {
    pub(crate) grant: GrantId,
    pub(crate) open: u64,
    pub(crate) lock_owner: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Made {
    /// id -> (the position that made it, the object).
    created: HashMap<u64, (u64, ObjectId)>,
    /// Files whose last name went while open, by the id that keeps each.
    kept: HashMap<u64, ObjectId>,
    held: HashSet<ObjectId>,
    /// What ADOPT has handed over under each live grant.
    handed: HashSet<Handed>,
    /// The kept files an earlier instance left have been taken up.
    pub(crate) restored: bool,
    /// The name changes run since the mark. Nothing in it names what another
    /// names.
    batch: Vec<Touch>,
    /// The pages of names as they come.
    pub(crate) names: Names,
    /// Set by the last page.
    pub(crate) recovery: Option<Arc<Recovery>>,
    /// Where the repeat stands, while there is one.
    pub(crate) repeat: Option<Replay>,
}

impl Made {
    /// Whether any of a page is new. What was handed over under a grant that
    /// has gone is forgotten: State bounds what is left.
    pub(crate) fn hand_over(&mut self, page: &[Handed], live: &[GrantId]) -> bool {
        self.handed.retain(|handed| live.contains(&handed.grant));
        let before = self.handed.len();
        self.handed.extend(page);
        self.handed.len() > before
    }

    /// Room for one more: at most what a holder can have unsent, twice over.
    pub(crate) fn room(&self) -> Result<()> {
        let held = u64::try_from(self.created.len() + self.kept.len()).unwrap_or(u64::MAX);
        if held >= 2 * CAP_ENTRIES {
            return Err(DQUOT);
        }
        Ok(())
    }

    pub(crate) fn created(&mut self, id: u64, at: u64, object: ObjectId) {
        self.created.insert(id, (at, object));
    }

    pub(crate) fn kept(&mut self, id: u64, object: ObjectId) {
        self.kept.insert(id, object);
        self.held.insert(object);
    }

    pub(crate) fn dropped(&mut self, id: u64) {
        if let Some(object) = self.kept.remove(&id) {
            self.held.remove(&object);
        }
    }

    pub(crate) fn get(&self, id: u64) -> Option<ObjectId> {
        self.created.get(&id).map(|(_, object)| *object)
    }

    /// What the holder's own id `id` names: something it made, or keeps.
    pub(crate) fn named(&self, id: u64) -> Option<ObjectId> {
        self.get(id).or_else(|| self.kept.get(&id).copied())
    }

    /// The hidden name of `object` is gone.
    pub(crate) fn unkept(&mut self, object: ObjectId) {
        self.kept.retain(|_, kept| *kept != object);
        self.held.remove(&object);
    }

    /// Before a name change runs: whether the mark has to move first, past
    /// everything that ran before it. Decides only: the batch stays as it is
    /// until the mark has moved ([`Self::joined`]), so that a mark that fails
    /// is asked for again by the same change.
    pub(crate) fn must_mark(&self, change: &Touch) -> bool {
        let mut next = self.batch.clone();
        next.push(change.clone());
        batch_end(&next, 0) < next.len()
    }

    /// The change is about to run, the mark having moved where it had to: it
    /// is in the batch, and what the mark covers is not.
    pub(crate) fn joined(&mut self, change: Touch) {
        self.batch.push(change);
        let end = batch_end(&self.batch, 0);
        if end < self.batch.len() {
            self.batch.drain(..end);
        }
    }

    /// The change that was joined did not run: it is not in the batch.
    pub(crate) fn withdrawn(&mut self) {
        self.batch.pop();
    }

    pub(crate) fn keeps(&self, object: ObjectId) -> bool {
        self.held.contains(&object)
    }

    /// The holder has written down the handles of everything up to `known`.
    pub(crate) fn known(&mut self, known: u64) {
        self.created.retain(|_, (at, _)| *at > known);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glidenfs_kernels::ownership::{
        NodeId,
        redo::{Class, Name},
    };

    fn touch(names: &[u64], objects: &[u64]) -> Touch {
        Touch {
            class: Class::Names,
            names: names
                .iter()
                .map(|n| Name {
                    folder: NodeId(1),
                    name: *n,
                })
                .collect(),
            objects: objects.iter().map(|o| NodeId(*o)).collect(),
        }
    }

    /// A pure decision of the object level, tested where the mark is not
    /// involved: a change that needs the mark asks for it until it has
    /// moved, however often its first ask failed, also a change with no name
    /// (a Drop) that clashes by its object.
    #[test]
    fn a_mark_that_failed_is_asked_for_again() {
        for next in [touch(&[7], &[]), touch(&[], &[5])] {
            let mut made = Made::default();
            let first = touch(&[7], &[5]);
            assert!(!made.must_mark(&first));
            made.joined(first);
            assert!(made.must_mark(&next), "{next:?}");
            // The mark failed: nothing was changed, so the retry asks again.
            assert!(made.must_mark(&next), "{next:?}");
            // It moved: the old batch is behind the mark.
            made.joined(next.clone());
            assert!(!made.must_mark(&touch(&[9], &[])));
            assert_eq!(made.batch.len(), 1);
        }
    }

    #[test]
    fn a_change_that_did_not_run_leaves_the_batch() {
        let mut made = Made::default();
        made.joined(touch(&[1], &[]));
        made.withdrawn();
        assert!(!made.must_mark(&touch(&[1], &[])));
    }
}
