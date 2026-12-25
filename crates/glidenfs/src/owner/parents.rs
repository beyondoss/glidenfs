//! Which folder each file was last found in, so that a request on a file's
//! handle can be placed. Bounded; what is not remembered is not known, which
//! takes back everything lent (`ownership::parents`).
use crate::{core::ObjectId, sync::lock};
use glidenfs_kernels::ownership::{GrantId, Node, OwnerId};
use std::{
    collections::HashMap,
    sync::{Mutex, RwLock},
};

/// The most files remembered: about 40 bytes each.
const FILES: usize = 1 << 18;

#[derive(Default)]
struct Map {
    folders: HashMap<ObjectId, ObjectId>,
    /// Where objects were last found to lie, so that a request on one climbs
    /// no `..`. Anything forgotten may have moved a folder: all of it goes.
    chains: HashMap<ObjectId, Node>,
    /// Counts what was forgotten, so that a lookup that began before does not
    /// put back a folder a rename has made wrong.
    forgotten: u64,
}

pub(crate) struct Parents {
    map: RwLock<Map>,
    most: usize,
}

impl Default for Parents {
    fn default() -> Self {
        Self {
            map: RwLock::default(),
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
        self.map.read().map_or(u64::MAX, |map| map.forgotten)
    }

    pub(crate) fn remember(&self, file: ObjectId, folder: ObjectId, stamp: u64) {
        let Ok(mut map) = self.map.write() else {
            return;
        };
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
        if let Ok(mut map) = self.map.write() {
            map.folders.remove(&file);
            map.chains.clear();
            map.forgotten += 1;
        }
    }

    /// The chain of `id`, if nothing has been forgotten since it was kept.
    pub(crate) fn chain(&self, id: ObjectId) -> Option<Node> {
        self.map.read().ok()?.chains.get(&id).cloned()
    }

    /// Keep the chain read since `stamp` was taken. One that is not known may
    /// become known, so it is read again.
    pub(crate) fn keep_chain(&self, id: ObjectId, chain: &Node, stamp: u64) {
        if chain.is_empty() {
            return;
        }
        let Ok(mut map) = self.map.write() else {
            return;
        };
        if map.forgotten != stamp {
            return;
        }
        if map.chains.len() >= self.most {
            map.chains.clear();
        }
        map.chains.insert(id, chain.clone());
    }

    pub(crate) fn of(&self, file: ObjectId) -> Option<ObjectId> {
        self.map.read().ok()?.folders.get(&file).copied()
    }
}

/// The most files one owner's memory holds.
const REACHED: usize = 1 << 17;
/// The most folders one file is remembered in: the newest.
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
        if folders.is_empty() {
            owners.remove(&owner);
        }
    }

    /// A LOOKUP found a name of `file` in a folder, or a change of the log
    /// gave it one there. The newest is kept: one that no longer fit would be
    /// looked up for ever, its holder's earlier grants filling every place.
    pub(crate) fn found(&self, owner: OwnerId, file: ObjectId, at: (GrantId, ObjectId)) {
        self.with(owner, file, |folders| {
            folders.retain(|held| *held != at);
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

    /// Only those that hold a grant keep anything: one may have been found
    /// for an owner as it ended.
    pub(crate) fn retain(&self, granted: &[OwnerId]) {
        if let Ok(mut owners) = lock(&self.owners) {
            owners.retain(|owner, _| granted.contains(owner));
        }
    }

    /// The owner's log has gone.
    pub(crate) fn drop_owner(&self, owner: OwnerId) {
        if let Ok(mut owners) = lock(&self.owners) {
            owners.remove(&owner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Kept: which rename makes a chain wrong is not told apart, and a read that
    // overlaps one is a race no wire test can time.
    #[test]
    #[allow(clippy::unreachable, reason = "one byte is a handle")]
    fn a_lookup_under_a_later_grant_is_remembered() {
        let id = |byte| ObjectId::new(&[byte]).unwrap_or_else(|| unreachable!());
        let (reached, owner) = (Reached::default(), OwnerId(1));
        for grant in 1..=4 {
            reached.found(owner, id(1), (GrantId(grant), id(2)));
            assert_eq!(reached.of(owner, id(1), GrantId(grant)), [id(2)]);
        }
    }

    #[test]
    #[allow(clippy::unreachable, reason = "one byte is a handle")]
    fn a_kept_chain_goes_with_anything_forgotten() {
        let id = |byte| ObjectId::new(&[byte]).unwrap_or_else(|| unreachable!());
        let parents = Parents::default();
        let chain = vec![glidenfs_kernels::ownership::NodeId(1)];
        let before = parents.stamp();
        parents.keep_chain(id(1), &chain, before);
        assert!(parents.chain(id(1)).is_some());
        parents.forget(id(2));
        assert!(parents.chain(id(1)).is_none());
        parents.keep_chain(id(1), &chain, before);
        assert!(parents.chain(id(1)).is_none(), "read before the rename");
    }
}
