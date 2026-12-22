//! Stable identities and names outlive resident descriptors. All catalog
//! updates occur under handles, inside the relevant directory locks.
use super::*;
use crate::status::{DELAY, NO_SPACE, NOENT, SERVERFAULT, STALE};
use glidenfs_kernels::descriptors;
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Route {
    parent: Vec<u8>,
    name: Vec<u8>,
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
    // Valid while cold. Resident nodes carry the current generation.
    change: Option<u64>,
}

impl Entry {
    fn contains(&self, route: &Route) -> bool {
        self.first == *route || self.aliases.contains(route)
    }
}

pub(super) struct Catalog {
    entries: HashMap<Vec<u8>, Entry>,
    reserved: HashSet<Route>,
    free: usize,
    /// Namespace changes refused because the catalog has no room for a route.
    refused: crate::report::Counter,
}

impl Catalog {
    pub(super) fn new(exports: usize) -> Self {
        Self {
            entries: HashMap::new(),
            reserved: HashSet::new(),
            free: descriptors::names(exports),
            refused: crate::report::Counter::new(),
        }
    }

    fn reserve(&mut self, route: Route) -> Result<()> {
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
            self.entries.insert(
                id.to_vec(),
                Entry {
                    inode,
                    first: route,
                    aliases: BTreeSet::new(),
                    change: None,
                },
            );
        }
        Ok(())
    }

    pub(super) fn unlink(&mut self, node: &Node, parent: &Node, name: &[u8]) -> Result<()> {
        let entry = self.entries.get_mut(&node.id).ok_or(STALE)?;
        let route = Route::new(&parent.id, name);
        if entry.first == route {
            if let Some(other) = entry.aliases.pop_first() {
                entry.first = other;
            } else {
                self.entries.remove(&node.id);
            }
        } else if !entry.aliases.remove(&route) {
            return Err(STALE);
        }
        self.free += 1;
        Ok(())
    }

    /// Drop everything recorded for `id` and give back the names it held.
    pub(super) fn forget(&mut self, id: &[u8]) {
        if let Some(entry) = self.entries.remove(id) {
            self.free += 1 + entry.aliases.len();
        }
    }

    #[cfg(test)]
    pub(super) fn knows(&self, id: &[u8]) -> bool {
        self.entries.contains_key(id)
    }

    pub(super) fn change(&self, id: &[u8]) -> Option<u64> {
        self.entries.get(id)?.change
    }
}

pub(super) struct Slot<'a>(&'a Mutex<Handles>);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Ok(mut handles) = self.0.lock() {
            handles.reservations -= 1;
        }
    }
}

pub(super) enum Source<'a> {
    Child(&'a Node, &'a [u8]),
    Created(&'a Node, &'a [u8], Slot<'a>),
    Cold(&'a [u8]),
    Staged,
}

impl Source<'_> {
    // Plan first. A full name catalog must not displace a parked descriptor,
    // and a full resident queue must not consume a name on a failed LOOKUP.
    fn registration(&self, catalog: &Catalog, node: &Node) -> Result<Option<Route>> {
        let (parent, name) = match self {
            Self::Cold(expected) if *expected != node.id => return Err(STALE),
            Self::Cold(_) | Self::Staged => return Ok(None),
            Self::Child(parent, name) | Self::Created(parent, name, _) => (parent, name),
        };
        let known = catalog.entries.get(&node.id);
        if let Some(entry) = known {
            if entry.inode != node.key.1 {
                return Err(STALE);
            }
            if entry.first.parent == parent.id && entry.first.name == *name {
                return Ok(None);
            }
        }
        let route = Route::new(&parent.id, name);
        if known.is_some_and(|e| e.aliases.contains(&route)) {
            return Ok(None);
        }
        if catalog.free == 0 && !catalog.reserved.contains(&route) {
            catalog
                .refused
                .bump("handle_catalog_refused", &"no route slots free");
            // Only a removal frees a name, so a retry would not end.
            return Err(SERVERFAULT);
        }
        Ok(Some(route))
    }
}

/// Resident children, oldest first. A key is removed by its age, so dropping
/// one of a hundred thousand costs no scan.
#[derive(Default)]
pub(super) struct Queue {
    next: u64,
    by_age: BTreeMap<u64, Key>,
    ages: HashMap<Key, u64>,
}

impl Queue {
    pub(super) fn len(&self) -> usize {
        self.by_age.len()
    }

    fn push(&mut self, key: Key) {
        self.remove(&key);
        self.next += 1;
        self.by_age.insert(self.next, key);
        self.ages.insert(key, self.next);
    }

    fn pop(&mut self) -> Option<Key> {
        let (_, key) = self.by_age.pop_first()?;
        self.ages.remove(&key);
        Some(key)
    }

    pub(super) fn remove(&mut self, key: &Key) {
        if let Some(age) = self.ages.remove(key) {
            self.by_age.remove(&age);
        }
    }
}

type Descent = (Arc<Node>, Vec<(Vec<u8>, Route)>);

impl Handles {
    pub(super) fn resident(&mut self, key: Key, source: &Source<'_>) -> Result<Option<Arc<Node>>> {
        if let Some(node) = self.objects.get(&key) {
            if let Some(route) = source.registration(&self.catalog, node)? {
                self.catalog.remember(&node.id, node.key.1, route)?;
            }
            return Ok(Some(node.clone()));
        }
        Ok(None)
    }

    // FIFO is bounded even when a stream of files is immediately removed.
    // Only these two maps own strong references to an idle child.
    fn room(&mut self) -> Result<Option<Arc<Node>>> {
        if self.order.len() + self.reservations < self.limit {
            return Ok(None);
        }
        for _ in 0..self.order.len() {
            let key = self.order.pop().ok_or(DELAY)?;
            let Some(node) = self.objects.get(&key) else {
                return Ok(None);
            };
            if Arc::strong_count(node) == 2
                && !node.detached()
                && node.pending.try_lock().is_ok_and(|p| p.is_empty())
                && let Some(entry) = self.catalog.entries.get_mut(&node.id)
                && let Some(change) = node.generation.try_lock().ok().map(|g| *g)
            {
                entry.change = Some(change);
                self.evicted = true;
                self.by_id.remove(&node.id);
                return Ok(self.objects.remove(&key));
            }
            self.order.push(key);
        }
        self.catalog
            .refused
            .bump("handle_table_refused", &"every resident handle is in use");
        Err(DELAY)
    }

    pub(super) fn new(limit: usize, catalog: Catalog) -> Self {
        Self {
            objects: HashMap::new(),
            by_id: HashMap::new(),
            catalog,
            order: Queue::default(),
            reservations: 0,
            evicted: false,
            limit,
        }
    }

    pub(super) fn admit(
        &mut self,
        node: &Arc<Node>,
        source: &Source<'_>,
    ) -> Result<Option<Arc<Node>>> {
        let registration = source.registration(&self.catalog, node)?;
        let old = match source {
            Source::Created(_, _, _slot) => None,
            _ => self.room()?,
        };
        if let Some(route) = registration {
            self.catalog.remember(&node.id, node.key.1, route)?;
        }
        self.order.push(node.key);
        self.by_id.insert(node.id.clone(), node.clone());
        self.objects.insert(node.key, node.clone());
        Ok(old)
    }

    fn route(&self, id: &[u8]) -> Result<Descent> {
        let mut route = Vec::new();
        let mut current = id;
        let mut seen = HashSet::new();
        loop {
            if let Some(node) = self.by_id.get(current) {
                return Ok((node.clone(), route));
            }
            if !seen.insert(current) {
                return Err(DELAY);
            }
            let entry = self.catalog.entries.get(current).ok_or(STALE)?;
            let edge = &entry.first;
            route.push((current.to_vec(), edge.clone()));
            current = &edge.parent;
        }
    }
}

#[cfg(test)]
impl Volume {
    /// Bound the resident table to `limit` objects.
    pub(crate) fn set_handle_limit(&self, limit: usize) -> Result<()> {
        lock(&self.handles)?.limit = limit;
        Ok(())
    }

    /// Leave room for `names` more names in the catalog of routes.
    pub(crate) fn set_name_budget(&self, names: usize) -> Result<()> {
        lock(&self.handles)?.catalog.free = names;
        Ok(())
    }

    /// Open the export root as a directory descriptor the way the namespace
    /// operations do, and report its open file status flags and descriptor
    /// flags: (is a directory, close-on-exec).
    pub(crate) fn root_directory_descriptor(&self) -> Result<(bool, bool)> {
        let dir = self.root.directory()?;
        let is_directory = dir.metadata()?.is_dir();
        let flags = rustix::io::fcntl_getfd(&dir)?;
        Ok((is_directory, flags.contains(rustix::io::FdFlags::CLOEXEC)))
    }

    /// Raise the change attribute of every cold object by `by`, as a
    /// concurrent writer that came and went leaves it.
    pub(crate) fn raise_cold_changes(&self, by: u64) {
        if let Ok(mut handles) = lock(&self.handles) {
            for entry in handles.catalog.entries.values_mut() {
                entry.change = entry.change.map(|change| change + by);
            }
        }
    }

    /// Hold a resident place as a CREATE in flight does, until dropped.
    pub(crate) fn hold_a_place(&self) -> Result<impl Drop + '_> {
        self.reserve_slot()
    }
}

impl Volume {
    // CREATE needs a descriptor after mkdirat or symlinkat. Reserve before
    // touching the namespace, including when other requests are in flight.
    pub(super) fn reserve_slot(&self) -> Result<Slot<'_>> {
        let mut handles = lock(&self.handles)?;
        let old = handles.room()?;
        handles.reservations += 1;
        drop(handles);
        drop(old);
        Ok(Slot(&self.handles))
    }

    // A successful syscall consumes the name even if sync or the following
    // open fails. A later lookup can still adopt the reservation.
    pub(super) fn publish(
        &self,
        parent: &Node,
        name: &[u8],
        op: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let route = Route::new(&parent.id, name);
        lock(&self.handles)?.catalog.reserve(route.clone())?;
        let result = op();
        if result.is_err() {
            let mut handles = lock(&self.handles)?;
            if handles.catalog.reserved.remove(&route) {
                handles.catalog.free += 1;
            }
        }
        result
    }

    pub(super) fn remember(&self, node: &Node, parent: &Node, name: &[u8]) -> Result<()> {
        lock(&self.handles)?
            .catalog
            .remember(&node.id, node.key.1, Route::new(&parent.id, name))
    }

    // If a writer arrived and the inode went cold again during stat, the
    // catalog generation will have advanced. Never combine that newer
    // generation with the old size. No I/O while holding the table lock.
    pub(super) fn entry_snapshot(&self, file: &File, change: bool) -> Result<(Metadata, u64)> {
        let metadata = Self::metadata(file)?;
        let seed = self.change_seed;
        if !change {
            return Ok((metadata, seed));
        }
        let key = Key::from(&metadata);
        {
            let handles = lock(&self.handles)?;
            if let Some(node) = handles.objects.get(&key).cloned() {
                drop(handles);
                return node.snapshot();
            }
            if !handles.evicted {
                return Ok((metadata, seed));
            }
        }
        let id = recovery::object_id(&self.identity_key, file, &metadata)?;
        for _ in 0..4 {
            let handles = lock(&self.handles)?;
            if let Some(node) = handles.objects.get(&key).cloned() {
                drop(handles);
                return node.snapshot();
            }
            let before = handles.catalog.change(&id);
            drop(handles);
            let fresh = Self::metadata(file)?;
            #[cfg(test)]
            crate::nfs::seam::after_entry_stat(self);
            let handles = lock(&self.handles)?;
            if !handles.objects.contains_key(&key) && handles.catalog.change(&id) == before {
                let change = before.unwrap_or(self.change_seed);
                return Ok((fresh, change));
            }
        }
        Err(DELAY)
    }

    pub(super) fn resolve(&self, id: &[u8]) -> Result<Arc<Node>> {
        'retry: for _ in 0..4 {
            let (mut node, route) = lock(&self.handles)?.route(id)?;
            for (expected, edge) in route.into_iter().rev() {
                let parent = node;
                let _guard = lock(&parent.namespace)?;
                {
                    let handles = lock(&self.handles)?;
                    if let Some(known) = handles.by_id.get(&expected) {
                        node = known.clone();
                        continue;
                    }
                    if !handles
                        .catalog
                        .entries
                        .get(&expected)
                        .is_some_and(|entry| entry.contains(&edge))
                    {
                        continue 'retry;
                    }
                }
                let child = Self::child_descriptor(&parent, &edge.name)
                    .map_err(|e| if e == NOENT { STALE } else { e })?;
                node = self.pin(child, Source::Cold(&expected))?;
            }
            return Ok(node);
        }
        Err(DELAY)
    }

    pub(super) fn cold_parent(&self, dir: &Node, key: Key) -> Result<Arc<Node>> {
        let id = {
            let handles = lock(&self.handles)?;
            if let Some(parent) = handles.objects.get(&key) {
                return Ok(parent.clone());
            }
            handles
                .catalog
                .entries
                .get(&dir.id)
                .map(|entry| &entry.first)
                .ok_or(STALE)?
                .parent
                .clone()
        };
        let parent = self.lookup(&id)?;
        if parent.key != key {
            return Err(DELAY);
        }
        Ok(parent)
    }
}

#[cfg(test)]
mod tests;
