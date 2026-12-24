//! Which folder each file was last found in, so that a request on a file's
//! handle can be placed. Bounded; what is not remembered is not known, which
//! takes back everything lent (`ownership::parents`).
use crate::{core::ObjectId, sync::lock};
use glidenfs_kernels::ownership::{GrantId, OwnerId};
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

/// The most files one owner's memory holds.
const REACHED: usize = 1 << 17;
/// A file with more names is plain NFS to a holder.
const NAMES: usize = 2;

type Folders = HashMap<ObjectId, Vec<(GrantId, ObjectId)>>;

/// Where each owner itself reached a file under a grant: its log made, moved
/// or linked it there, or its own LOOKUP found it. It answers only whether the
/// owner's change may run (`ownership::parents::reach`), never where another
/// client's request lands. An entry counts under its grant only.
#[derive(Default)]
pub(crate) struct Reached {
    owners: Mutex<HashMap<OwnerId, Folders>>,
}

impl Reached {
    fn with(&self, owner: OwnerId, file: ObjectId, f: impl FnOnce(&mut Vec<(GrantId, ObjectId)>)) {
        let Ok(mut owners) = lock(&self.owners) else {
            return;
        };
        let folders = owners.entry(owner).or_default();
        if folders.len() >= REACHED && !folders.contains_key(&file) {
            // Any one: its change is then looked up again, which is safe.
            if let Some(victim) = folders.keys().next().copied() {
                folders.remove(&victim);
            }
        }
        let entry = folders.entry(file).or_default();
        f(entry);
        if entry.is_empty() {
            folders.remove(&file);
        }
    }

    /// A LOOKUP found a name of `file` in `folder`.
    pub(crate) fn found(&self, owner: OwnerId, file: ObjectId, at: (GrantId, ObjectId)) {
        self.with(owner, file, |folders| {
            if !folders.contains(&at) && folders.len() < NAMES {
                folders.push(at);
            }
        });
    }

    /// A change of the log gave `file` a name in `folder`.
    pub(crate) fn named(&self, owner: OwnerId, file: ObjectId, at: (GrantId, ObjectId)) {
        self.with(owner, file, |folders| {
            if folders.len() >= NAMES {
                folders.remove(0);
            }
            folders.push(at);
        });
    }

    /// A change of the log took a name of `file` from `folder`.
    pub(crate) fn unnamed(&self, owner: OwnerId, file: ObjectId, folder: ObjectId) {
        self.with(owner, file, |folders| {
            if let Some(i) = folders.iter().position(|(_, held)| *held == folder) {
                folders.remove(i);
            }
        });
    }

    /// The folders `owner` reached `file` in under `grant`.
    pub(crate) fn of(&self, owner: OwnerId, file: ObjectId, grant: GrantId) -> Vec<ObjectId> {
        let Ok(owners) = lock(&self.owners) else {
            return Vec::new();
        };
        owners
            .get(&owner)
            .and_then(|folders| folders.get(&file))
            .into_iter()
            .flatten()
            .filter(|(under, _)| *under == grant)
            .map(|(_, folder)| *folder)
            .collect()
    }

    /// The owner holds no grant.
    pub(crate) fn drop_owner(&self, owner: OwnerId) {
        if let Ok(mut owners) = lock(&self.owners) {
            owners.remove(&owner);
        }
    }
}
