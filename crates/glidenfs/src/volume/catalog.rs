//! The names that lead back to an object whose handle is not resident: a
//! handle outlives the descriptor State keeps for it. A lock over this map is
//! a leaf (ARCHITECTURE.md, "Lock order"): nothing blocks under it but the one
//! `statat` a LOOKUP's registration verifies its name with.
use super::*;
use crate::status::{DELAY, NO_SPACE, SERVERFAULT, STALE};
use glidenfs_kernels::descriptors;
use std::collections::{BTreeSet, HashSet};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Route {
    pub(super) parent: Vec<u8>,
    pub(super) name: Vec<u8>,
}

impl Route {
    pub(super) fn new(parent: &[u8], name: &[u8]) -> Self {
        Self {
            parent: parent.to_vec(),
            name: name.to_vec(),
        }
    }
}

struct Entry {
    inode: u64,
    first: Route,
    aliases: BTreeSet<Route>,
}

impl Entry {
    fn contains(&self, route: &Route) -> bool {
        self.first == *route || self.aliases.contains(route)
    }
}

pub(super) struct Catalog {
    entries: HashMap<Vec<u8>, Entry>,
    /// The entry of each inode: what `..` of a directory leads to.
    inodes: HashMap<u64, Vec<u8>>,
    reserved: HashSet<Route>,
    free: usize,
    /// Namespace changes refused because the catalog has no room for a route.
    refused: crate::report::Counter,
}

impl Catalog {
    pub(super) fn new(exports: usize) -> Self {
        Self {
            entries: HashMap::new(),
            inodes: HashMap::new(),
            reserved: HashSet::new(),
            free: descriptors::names(exports),
            refused: crate::report::Counter::new(),
        }
    }

    /// Hold room for a name about to be made, before the disk changes.
    pub(super) fn reserve(&mut self, route: Route) -> Result<()> {
        if self.free == 0 {
            self.refused
                .bump("handle_catalog_refused", &"no route slots free");
            return Err(NO_SPACE);
        }
        if !self.reserved.insert(route) {
            return Err(DELAY);
        }
        self.free -= 1;
        Ok(())
    }

    /// Give back a reservation whose name was not made.
    pub(super) fn unreserve(&mut self, route: &Route) {
        if self.reserved.remove(route) {
            self.free += 1;
        }
    }

    pub(super) fn remember(&mut self, id: &[u8], inode: u64, route: Route) -> Result<()> {
        if let Some(entry) = self.entries.get(id) {
            if entry.inode != inode {
                return Err(STALE);
            }
            if entry.contains(&route) {
                return Ok(());
            }
        }
        if !self.reserved.remove(&route) {
            self.free = self.free.checked_sub(1).ok_or(SERVERFAULT)?;
        }
        if let Some(entry) = self.entries.get_mut(id) {
            entry.aliases.insert(route);
        } else {
            self.inodes.insert(inode, id.to_vec());
            self.entries.insert(
                id.to_vec(),
                Entry {
                    inode,
                    first: route,
                    aliases: BTreeSet::new(),
                },
            );
        }
        Ok(())
    }

    /// Record a name a lookup found, which nothing holds against REMOVE and
    /// RENAME. `still` says whether the name leads to the object now: they
    /// take their names out of here after the disk change, so a name recorded
    /// here while it exists is taken out by whoever removes it.
    pub(super) fn found(
        &mut self,
        id: &[u8],
        inode: u64,
        route: Route,
        still: impl FnOnce() -> bool,
    ) -> Result<()> {
        match self.entries.get(id) {
            Some(entry) if entry.inode != inode => return Err(STALE),
            Some(entry) if entry.contains(&route) => return Ok(()),
            _ => {}
        }
        if self.free == 0 && !self.reserved.contains(&route) {
            self.refused
                .bump("handle_catalog_refused", &"no route slots free");
            // Only a removal frees a name, so a retry would not end.
            return Err(SERVERFAULT);
        }
        if still() {
            self.remember(id, inode, route)?;
        }
        Ok(())
    }

    pub(super) fn unlink(&mut self, id: &[u8], route: &Route) -> Result<()> {
        let entry = self.entries.get_mut(id).ok_or(STALE)?;
        if entry.first == *route {
            if let Some(other) = entry.aliases.pop_first() {
                entry.first = other;
            } else {
                self.drop_entry(id);
            }
        } else if !entry.aliases.remove(route) {
            return Err(STALE);
        }
        self.free += 1;
        Ok(())
    }

    /// Drop everything recorded for `id` and give back the names it held.
    pub(super) fn forget(&mut self, id: &[u8]) {
        if let Some(entry) = self.drop_entry(id) {
            self.free += 1 + entry.aliases.len();
        }
    }

    fn drop_entry(&mut self, id: &[u8]) -> Option<Entry> {
        let entry = self.entries.remove(id)?;
        if self
            .inodes
            .get(&entry.inode)
            .is_some_and(|known| known == id)
        {
            self.inodes.remove(&entry.inode);
        }
        Some(entry)
    }

    /// The object last recorded with this inode.
    pub(super) fn id_of(&self, inode: u64) -> Option<&[u8]> {
        self.inodes.get(&inode).map(Vec::as_slice)
    }

    /// The name a cold handle of `id` is found by.
    pub(super) fn route(&self, id: &[u8]) -> Option<&Route> {
        self.entries.get(id).map(|e| &e.first)
    }

    #[cfg(test)]
    pub(super) fn knows(&self, id: &[u8]) -> bool {
        self.entries.contains_key(id)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
impl Volume {
    /// Leave room for `names` more names in the catalog of routes.
    pub(crate) fn set_name_budget(&self, names: usize) -> Result<()> {
        lock(&self.catalog)?.free = names;
        Ok(())
    }
}
