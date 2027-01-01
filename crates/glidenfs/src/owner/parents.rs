//! Which folder each file was last found in, so that a request on a file's
//! handle can be placed. Bounded; what is not remembered is not known, which
//! takes back everything lent (`ownership::parents`).
use crate::{
    core::ObjectId,
    sync::{Rank, Ranked, RankedRw, lock},
};
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId,
    parents::{Since, running_at},
};
use std::collections::HashMap;

/// The most files remembered: about 40 bytes each.
const FILES: usize = 1 << 18;

/// What a change of names may have made wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Changed {
    /// A folder may sit elsewhere than it did.
    Folder,
    /// Only a name of the object with this inode: no folder moved.
    Name(u64),
}

#[derive(Default)]
struct Map {
    folders: HashMap<ObjectId, ObjectId>,
    /// Where objects were last found to lie, so that a request on one climbs
    /// no `..`. Anything forgotten may have moved a folder: all of it goes.
    chains: HashMap<ObjectId, Node>,
    /// Counts what was forgotten, so that a lookup that began before does not
    /// put back a folder a rename has made wrong.
    forgotten: u64,
    /// [`Self::forgotten`] as of the latest change that may have moved a folder.
    folders_moved: u64,
    /// [`Self::forgotten`] as of the latest change of a name of each inode.
    named: HashMap<u64, u64>,
    /// An inode not in `named` may have had a name changed as late as this: the
    /// map was cleared then.
    named_floor: u64,
}

pub(crate) struct Parents {
    map: RankedRw<Map>,
    most: usize,
}

impl Default for Parents {
    fn default() -> Self {
        Self {
            map: RankedRw::new(Rank::OwnerParents, Map::default()),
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

    /// Every file remembered with its folder, for a server that takes over.
    pub(super) fn carry(&self) -> Vec<(ObjectId, ObjectId)> {
        self.map.read().map_or_else(
            |_poisoned| Vec::new(),
            |map| map.folders.iter().map(|(f, d)| (*f, *d)).collect(),
        )
    }

    pub(super) fn restore(&self, folders: Vec<(ObjectId, ObjectId)>) {
        if let Ok(mut map) = self.map.write() {
            map.folders.extend(folders.into_iter().take(self.most));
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

    pub(crate) fn forget(&self, file: ObjectId, changed: Changed) {
        if let Ok(mut map) = self.map.write() {
            map.folders.remove(&file);
            map.chains.clear();
            map.forgotten = map.forgotten.saturating_add(1);
            let stamp = map.forgotten;
            match changed {
                Changed::Folder => map.folders_moved = stamp,
                Changed::Name(inode) => {
                    if map.named.len() >= self.most && !map.named.contains_key(&inode) {
                        map.named.clear();
                        map.named_floor = stamp;
                    }
                    map.named.insert(inode, stamp);
                }
            }
        }
    }

    /// Where a running request's chain, read at `read_at`, counts as being
    /// now (`ownership::parents::running_at`). `own`: the request itself
    /// changes the name of what the chain ends in.
    pub(crate) fn running(&self, chain: &Node, read_at: u64, own: bool) -> Node {
        let Ok(map) = self.map.read() else {
            return Node::new();
        };
        let object = chain.last().and_then(|node| map.named.get(&node.0));
        let since = Since {
            folders: map.folders_moved,
            object: object.copied().unwrap_or(map.named_floor),
        };
        running_at(chain.clone(), read_at, map.forgotten, since, own)
    }

    /// The latest change after which a folder may sit elsewhere; poisoned,
    /// any request's chain counts as read before it.
    pub(crate) fn folders_moved(&self) -> u64 {
        self.map.read().map_or(u64::MAX, |map| map.folders_moved)
    }

    /// A folder may sit elsewhere than it did, and no one object's name is
    /// known to have changed.
    pub(crate) fn folder_moved(&self) {
        if let Ok(mut map) = self.map.write() {
            map.chains.clear();
            map.forgotten = map.forgotten.saturating_add(1);
            map.folders_moved = map.forgotten;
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
/// One place an owner reached a file: owner, file, grant, folder.
pub(super) type CarriedReached = (u128, ObjectId, u64, ObjectId);

/// Where each owner itself reached a file under a grant: its log made, moved
/// or linked it there, or its own LOOKUP found it. It answers only whether the
/// owner's change may run (`ownership::parents::reach`), never where another
/// client's request lands. An entry counts under its grant only.
pub(crate) struct Reached {
    owners: Ranked<HashMap<OwnerId, Folders>>,
}

impl Default for Reached {
    fn default() -> Self {
        Self {
            owners: Ranked::new(Rank::OwnerReached, HashMap::new()),
        }
    }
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

    /// Each owner's files with where it reached them, for a server that takes
    /// over.
    pub(super) fn carry(&self) -> Vec<CarriedReached> {
        let Ok(owners) = lock(&self.owners) else {
            return Vec::new();
        };
        owners
            .iter()
            .flat_map(|(owner, files)| {
                files.iter().flat_map(|(file, folders)| {
                    folders
                        .iter()
                        .map(|(grant, folder)| (owner.0, *file, grant.0, *folder))
                })
            })
            .collect()
    }

    pub(super) fn restore(&self, carried: Vec<CarriedReached>) {
        for (owner, file, grant, folder) in carried {
            self.found(OwnerId(owner), file, (GrantId(grant), folder));
        }
    }

    /// A LOOKUP found a name of `file` in a folder, or a change of the log
    /// gave it one there. The newest is kept: one that no longer fit would be
    /// looked up for ever, its holder's earlier grants filling every place.
    pub(crate) fn found(&self, owner: OwnerId, file: ObjectId, at: (GrantId, ObjectId)) {
        self.with(owner, file, |folders| {
            folders.retain(|held| *held != at);
            if folders.len() >= NAMES {
                folders.drain(..1);
            }
            folders.push(at);
        });
    }

    /// A change of the log took a name of `file` from `folder`.
    pub(crate) fn unnamed(&self, owner: OwnerId, file: ObjectId, folder: ObjectId) {
        self.with(owner, file, |folders| {
            if let Some(i) = folders.iter().position(|(_, held)| *held == folder) {
                folders.drain(i..=i);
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
        parents.forget(id(2), Changed::Folder);
        assert!(parents.chain(id(1)).is_none());
        parents.keep_chain(id(1), &chain, before);
        assert!(parents.chain(id(1)).is_none(), "read before the rename");
    }
}
