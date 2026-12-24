//! Which folder each file was last found in, so that a request on a file's
//! handle can be placed. Bounded; what is not remembered is not known, which
//! takes back everything lent (`ownership::parents`).
use crate::{core::ObjectId, sync::lock};
use std::{collections::HashMap, sync::Mutex};

/// The most files remembered: about 40 bytes each.
const FILES: usize = 1 << 18;

#[derive(Default)]
struct Map {
    folders: HashMap<ObjectId, ObjectId>,
    /// Counts what was forgotten, so that a lookup that began before does not
    /// put back a folder a rename has made wrong.
    forgotten: u64,
}

pub(crate) struct Parents {
    map: Mutex<Map>,
    most: usize,
}

impl Default for Parents {
    fn default() -> Self {
        Self {
            map: Mutex::default(),
            most: FILES,
        }
    }
}

impl Parents {
    #[cfg(test)]
    pub(crate) fn holding(most: usize) -> Self {
        Self {
            most,
            ..Self::default()
        }
    }

    /// Taken before the name is looked up, and given to [`Self::remember`].
    pub(crate) fn stamp(&self) -> u64 {
        lock(&self.map).map_or(u64::MAX, |map| map.forgotten)
    }

    pub(crate) fn remember(&self, file: ObjectId, folder: ObjectId, stamp: u64) {
        let Ok(mut map) = lock(&self.map) else { return };
        if map.forgotten != stamp {
            return;
        }
        if map.folders.len() >= self.most && !map.folders.contains_key(&file) {
            // Any one: it is then not known, which is safe.
            if let Some(victim) = map.folders.keys().next().copied() {
                map.folders.remove(&victim);
            }
        }
        map.folders.insert(file, folder);
    }

    pub(crate) fn forget(&self, file: ObjectId) {
        if let Ok(mut map) = lock(&self.map) {
            map.folders.remove(&file);
            map.forgotten += 1;
        }
    }

    pub(crate) fn of(&self, file: ObjectId) -> Option<ObjectId> {
        lock(&self.map).ok()?.folders.get(&file).copied()
    }
}
