//! What one owner's log has made that it may still name by its own ids, the
//! batch of name changes since its mark, and what a repeat after a restart
//! knows. Held in memory: a restart is answered by the holder sending its
//! names again (`replay`).
use super::replay::{Expect, Kind, Names};
use crate::{core::ObjectId, status::DQUOT, xdr::Result};
use glidenfs_kernels::ownership::{
    CAP_ENTRIES,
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

#[derive(Default)]
pub(crate) struct Made {
    /// id -> (the position that made it, the object).
    created: HashMap<u64, (u64, ObjectId)>,
    /// Files whose last name went while open, by the id that keeps each.
    kept: HashMap<u64, ObjectId>,
    held: HashSet<ObjectId>,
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
    /// file -> folder, for the files a repeat's names show and its changes
    /// move. The volume's own table may drop them (`parents`), and a holder
    /// looking one up by name would look for a name a later entry gives it.
    /// At most two a name entry.
    folders: HashMap<ObjectId, ObjectId>,
}

impl Made {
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

    /// Before a name change runs: whether the mark has to move first, past
    /// everything that ran before it. The change then starts a batch.
    pub(crate) fn batch(&mut self, change: Touch) -> bool {
        self.batch.push(change);
        let end = batch_end(&self.batch, 0);
        let full = end < self.batch.len();
        if full {
            self.batch.drain(..end);
        }
        full
    }

    pub(crate) fn placed(&mut self, file: ObjectId, folder: ObjectId) {
        self.folders.insert(file, folder);
    }

    /// As [`Self::placed`], for a change that ran: only a repeat needs it.
    pub(crate) fn ran_in(&mut self, file: ObjectId, folder: ObjectId) {
        if self.repeat.is_some() {
            self.placed(file, folder);
        }
    }

    pub(crate) fn folder_of(&self, file: ObjectId) -> Option<ObjectId> {
        self.folders.get(&file).copied()
    }

    pub(crate) fn keeps(&self, object: ObjectId) -> bool {
        self.held.contains(&object)
    }

    /// The holder has written down the handles of everything up to `known`.
    pub(crate) fn known(&mut self, known: u64) {
        self.created.retain(|_, (at, _)| *at > known);
    }
}
