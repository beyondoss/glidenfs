//! What one owner's log has made that it may still name by its own ids, the
//! batch of name changes since its mark, and what a repeat after a restart
//! knows. Held in memory: a restart is answered by the holder sending its
//! names again (`replay`).
use super::{
    Ownership,
    replay::{Expect, Kind},
    told::{Charge, Tally},
};
use crate::{
    core::ObjectId,
    status::{DQUOT, SERVERFAULT},
    sync::lock,
    xdr::Result,
};
use glidenfs_kernels::ownership::{
    GrantId, OwnerId, Principal, TOLD_LOG, keeps_left, may_keep,
    redo::{Batch, Replay, Touch},
    told_no_more,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, TryLockError},
};

/// One caller's hold of an owner's lock. Its entry stays while the owner has a
/// log or somebody holds it, and no longer: owners come and go, and what is
/// left of one that has gone would never be taken away.
pub(super) struct LogOf<'a> {
    owners: &'a Ownership,
    owner: OwnerId,
    /// Some until dropped.
    log: Option<Arc<Mutex<Made>>>,
}

impl LogOf<'_> {
    pub(super) fn lock(&self) -> Result<MutexGuard<'_, Made>> {
        lock(self.log.as_deref().ok_or(SERVERFAULT)?)
    }

    /// The lock if nobody has it, else None.
    pub(super) fn try_lock(&self) -> Result<Option<MutexGuard<'_, Made>>> {
        match self.log.as_deref().ok_or(SERVERFAULT)?.try_lock() {
            Ok(made) => Ok(Some(made)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(e)) => {
                crate::sync::poisoned(&e);
                Err(SERVERFAULT)
            }
        }
    }
}

impl Drop for LogOf<'_> {
    fn drop(&mut self) {
        let Ok(mut applying) = lock(&self.owners.applying) else {
            return;
        };
        // Let go under the map's lock, so that the last of two sees it is.
        self.log = None;
        let unheld = applying
            .get(&self.owner)
            .is_some_and(|log| Arc::strong_count(log) == 1);
        if unheld
            && let Ok(table) = lock(&self.owners.table)
            && !table.server.logs.iter().any(|log| log.owner == self.owner)
        {
            applying.remove(&self.owner);
        }
    }
}

impl Ownership {
    /// The lock of `owner`: its changes and ADOPTs run one after another.
    pub(super) fn log_of(&self, owner: OwnerId) -> Result<LogOf<'_>> {
        let log = Arc::clone(lock(&self.applying)?.entry(owner).or_default());
        Ok(LogOf {
            owners: self,
            owner,
            log: Some(log),
        })
    }
}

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
    /// What `created` is counted as beside every other log's: set before the
    /// first is put in.
    charge: Option<Charge>,
    /// Files whose last name went while open, by the id that keeps each.
    kept: HashMap<u64, ObjectId>,
    held: HashSet<ObjectId>,
    /// What ADOPT has handed over under each live grant.
    handed: HashSet<Handed>,
    /// The kept files an earlier instance left have been taken up.
    pub(crate) restored: bool,
    /// The name changes run since the mark.
    batch: Batch,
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

    /// The log is of `sandbox`: what it tells apart is counted there.
    pub(super) fn charged_to(&mut self, tally: &Arc<Tally>, sandbox: Principal) {
        self.charge
            .get_or_insert_with(|| Charge::new(Arc::clone(tally), sandbox));
        self.recharge();
    }

    fn recharge(&mut self) {
        let told = self.told();
        if let Some(charge) = &mut self.charge {
            charge.set(told);
        }
    }

    /// How many creates are still told apart.
    pub(super) fn told(&self) -> u64 {
        count(self.created.len())
    }

    /// Room for one more of them in this log ([`TOLD_LOG`]); whether its
    /// sandbox and the export have room is asked before the change starts.
    pub(crate) fn room(&self) -> Result<()> {
        if self.told() >= TOLD_LOG {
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
        self.recharge();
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
        self.created.retain(|_, (at, _)| !told_no_more(*at, known));
        // Or a log that once held many would keep their table, uncounted.
        self.created.shrink_to_fit();
        self.recharge();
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
