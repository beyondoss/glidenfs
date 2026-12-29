//! What one owner's log has made that it may still name by its own ids, and
//! the batch of name changes since its mark. Held in memory: after a restart
//! the holder asks for the handles (`find`).
use super::Ownership;
use crate::sync::{Held, Rank, Ranked, Untaken};
use crate::{
    core::ObjectId,
    status::{DQUOT, SERVERFAULT},
    sync::lock,
    xdr::Result,
};
use glidenfs_kernels::ownership::{
    GrantId, OwnerId, Position, keeps_left, may_keep,
    redo::{Batch, Touch},
    server::MAX_LOGS,
    window::{WINDOW, keeps},
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, MutexGuard},
};

/// One caller's hold of an owner's lock. Its entry stays while the owner has a
/// log or somebody holds it, and no longer: owners come and go, and what is
/// left of one that has gone would never be taken away.
pub(super) struct LogOf<'a> {
    owners: &'a Ownership,
    owner: OwnerId,
    /// Some until dropped.
    log: Option<Arc<Ranked<Made>>>,
}

impl LogOf<'_> {
    pub(super) fn lock(&self) -> Result<Held<MutexGuard<'_, Made>>> {
        lock(self.log.as_deref().ok_or(SERVERFAULT)?)
    }

    /// The lock if nobody has it, else None.
    pub(super) fn try_lock(&self) -> Result<Option<Held<MutexGuard<'_, Made>>>> {
        match self.log.as_deref().ok_or(SERVERFAULT)?.try_lock() {
            Ok(made) => Ok(Some(made)),
            Err(Untaken::Busy) => Ok(None),
            Err(Untaken::Poisoned(e)) => {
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
        let log = Arc::clone(
            lock(&self.applying)?
                .entry(owner)
                .or_insert_with(Made::lockable),
        );
        Ok(LogOf {
            owners: self,
            owner,
            log: Some(log),
        })
    }
}

/// What one id kept takes at most: a bucket of 40 bytes and its control byte,
/// in a table no emptier than 7 in 16.
const ID_BYTES: u64 = 96;

/// What one owner's log takes of the machine's memory: a window of ids.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a constant of 24 KiB, evaluated by the compiler"
)]
pub(crate) const LOG_BYTES: usize = (WINDOW * ID_BYTES) as usize;

/// The ids of one volume's logs together: at most a window of creates each.
#[allow(clippy::disallowed_macros, reason = "the compiler evaluates it")]
const _: () = assert!(MAX_LOGS as u64 * WINDOW * ID_BYTES <= 96 << 20);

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
    /// id -> (the position that made it, the object), of the creates inside
    /// the window ([`Self::applied`]).
    pub(super) created: HashMap<u64, (u64, ObjectId)>,
    /// Files whose last name went while open, by the id that keeps each.
    pub(super) kept: HashMap<u64, ObjectId>,
    pub(super) held: HashSet<ObjectId>,
    /// What ADOPT has handed over under each live grant.
    pub(super) handed: HashSet<Handed>,
    /// The kept files an earlier instance left have been taken up.
    pub(crate) restored: bool,
    /// The name changes run since the mark.
    pub(super) batch: Batch,
}

impl Made {
    /// An owner's log with nothing in it, behind its lock.
    pub(crate) fn lockable() -> Arc<Ranked<Self>> {
        Arc::new(Ranked::new(Rank::OwnerLog, Self::default()))
    }

    /// Whether any of a page is new. What was handed over under a grant that
    /// has gone is forgotten: State bounds what is left.
    pub(crate) fn hand_over(&mut self, page: &[Handed], live: &[GrantId]) -> bool {
        self.handed.retain(|handed| live.contains(&handed.grant));
        let before = self.handed.len();
        self.handed.extend(page);
        self.handed.len() > before
    }

    /// The change at `applied` has its position: a create a whole window before
    /// it is named by id no more (`window::keeps`).
    pub(crate) fn applied(&mut self, applied: Position) {
        self.created
            .retain(|_, (at, _)| *at <= applied.0 && keeps(Position(*at), applied));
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

    /// What the create at `at` made under `id`, inside the window.
    pub(crate) fn made_at(&self, id: u64, at: u64) -> Option<ObjectId> {
        let made = self.created.get(&id).filter(|(seq, _)| *seq == at);
        made.map(|(_, object)| *object)
    }

    /// The deleted file kept under the holder's own id `id`.
    pub(crate) fn kept_file(&self, id: u64) -> Option<ObjectId> {
        self.kept.get(&id).copied()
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
