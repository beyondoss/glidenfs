//! What one owner's log has made that it may still name by its own ids, the
//! batch of name changes since its mark, and what a repeat after a restart
//! knows. Held in memory: a restart is answered by the holder sending its
//! names again (`replay`).
use super::replay::{Expect, Kind, Names};
use crate::{core::ObjectId, status::DQUOT, xdr::Result};
use glidenfs_kernels::ownership::{
    CAP_ENTRIES, GrantId, keeps_left, may_keep,
    redo::{Batch, Replay, Touch},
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
    /// The name changes run since the mark.
    batch: Batch,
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

    /// Room for one more create still told apart: at most what a holder can
    /// have unsent, twice over.
    pub(crate) fn room(&self) -> Result<()> {
        if count(self.created.len()) >= 2 * CAP_ENTRIES {
            return Err(DQUOT);
        }
        Ok(())
    }

    /// Room to keep one more file, of `most`; the one `id` already keeps is
    /// kept again by a repeat.
    pub(crate) fn room_to_keep(&self, id: u64, most: u64) -> Result<()> {
        if !may_keep(most, count(self.kept.len()), self.kept.contains_key(&id)) {
            return Err(DQUOT);
        }
        Ok(())
    }

    /// How many more files may be kept, of `most`.
    pub(crate) fn keeps_left(&self, most: u64) -> u64 {
        keeps_left(most, count(self.kept.len()))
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

    /// What the create at `at` made under `id`, if it is still told apart.
    pub(crate) fn made_at(&self, id: u64, at: u64) -> Option<ObjectId> {
        let made = self.created.get(&id).filter(|(seq, _)| *seq == at);
        made.map(|(_, object)| *object)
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
        self.batch.ends_before(change)
    }

    /// The change is about to run, the mark having moved where it had to: it
    /// is in the batch, and what the mark covers is not.
    pub(crate) fn joined(&mut self, change: Touch) {
        self.batch.join(change);
    }

    pub(crate) fn keeps(&self, object: ObjectId) -> bool {
        self.held.contains(&object)
    }

    /// The holder has written down the handles of everything up to `known`.
    pub(crate) fn known(&mut self, known: u64) {
        self.created.retain(|_, (at, _)| *at > known);
    }
}

fn count(entries: usize) -> u64 {
    u64::try_from(entries).unwrap_or(u64::MAX)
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
            assert!(made.must_mark(&next), "{next:?}");
        }
    }
}
