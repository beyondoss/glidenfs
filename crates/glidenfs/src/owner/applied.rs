//! What one owner's log has made that it may still name by its own ids. Held
//! in memory: a restart is answered by the holder sending its names again.
use crate::{core::ObjectId, status::DQUOT, xdr::Result};
use glidenfs_kernels::ownership::CAP_ENTRIES;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(crate) struct Made {
    /// id -> (the position that made it, the object).
    created: HashMap<u64, (u64, ObjectId)>,
    /// Files whose last name went while open, by the id that keeps each.
    kept: HashMap<u64, ObjectId>,
    held: HashSet<ObjectId>,
    /// The kept files an earlier instance left have been taken up.
    pub(crate) restored: bool,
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

    /// What the holder's own id `id` names: something it made, or keeps.
    pub(crate) fn named(&self, id: u64) -> Option<ObjectId> {
        self.get(id).or_else(|| self.kept.get(&id).copied())
    }

    /// The hidden name of `object` is gone.
    pub(crate) fn unkept(&mut self, object: ObjectId) {
        self.kept.retain(|_, kept| *kept != object);
        self.held.remove(&object);
    }

    pub(crate) fn keeps(&self, object: ObjectId) -> bool {
        self.held.contains(&object)
    }

    /// The holder has written down the handles of everything up to `known`.
    pub(crate) fn known(&mut self, known: u64) {
        self.created.retain(|_, (at, _)| *at > known);
    }
}
