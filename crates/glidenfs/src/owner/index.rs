//! Which inodes lie under each lent folder, so that a plain request on a file
//! with no known folder takes back only the grants that may hold it
//! (`ownership::parents::places`). Built by a walk of the folder's names, at
//! most once per grant, and kept by the changes of the holder's log. Until the
//! walk ends, or for a grant refused room, the grant is taken back as any other.
//! All indexes share one budget of inodes, of which one principal has at most
//! half (`ownership::parents::index_room`).
//!
//! An inode more than is there costs a take back; one less would let two have
//! the file. So nothing is removed but by the log taking a last name, and what
//! the log cannot account for (a plain request of the holder's that gives a
//! name under the folder, a folder moved under the walk) gives the index up for
//! good.
use super::{Ownership, Table};
use crate::{
    account::Account, core::ObjectId, export::Export, report::Counter, sync::lock, xdr::Result,
};
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId, Principal,
    index::{Walk, Walked, walk, wants_step},
    is_covered,
    parents::{Indexed, answer, index_room, passes, places},
    server::Grant,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

/// The most inodes of one index: what a table of 2^18 buckets holds, 2,359,312
/// bytes.
pub(crate) const MOST: usize = 229_376;
/// The inodes all indexes of one export hold at most, in full indexes:
/// 18,874,496 bytes of tables that are full.
const FULL: usize = 8;
/// About how many names one step of a walk reads.
const SLICE: usize = 16_384;

/// One step of a walk, taken out to be read without the lock.
pub(crate) struct Step {
    grant: Grant,
    todo: Option<Vec<ObjectId>>,
    most: usize,
    slice: usize,
}

/// What a step read: the folders still to read and the inodes found. `None`
/// for a folder of more names than an index holds.
pub(crate) type Read = Result<Option<(Vec<ObjectId>, Vec<u64>)>>;

struct Index {
    principal: Principal,
    state: Walk,
    /// The folders still to read.
    todo: Vec<ObjectId>,
    inodes: HashSet<u64>,
}

impl Index {
    fn hear(&mut self, what: Walked) {
        self.hear_during(what, false);
    }

    /// `changing`: a change is between the disk and this index.
    fn hear_during(&mut self, what: Walked, changing: bool) {
        self.state = walk(self.state, what, changing);
        if self.state == Walk::Over {
            self.todo = Vec::new();
            self.inodes = HashSet::new();
        }
    }
}

/// A change of a log that is not yet in its grant's index.
pub(crate) struct Changing<'a> {
    owners: &'a Ownership,
    grant: u64,
}

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        let Ok(mut table) = lock(&self.owners.table) else {
            return;
        };
        if let Some(changing) = table.indexes.changing.get_mut(&self.grant) {
            *changing = changing.saturating_sub(1);
            if *changing == 0 {
                table.indexes.changing.remove(&self.grant);
            }
        }
    }
}

pub(crate) struct Indexes {
    grants: HashMap<u64, Index>,
    /// Changes of each grant's log now between the disk and its index.
    changing: HashMap<u64, u32>,
    /// Who pays for the inodes, out of the machine's memory.
    account: Arc<Account>,
    /// The most inodes of one index; the budget of all is `FULL` of these.
    pub(crate) most: usize,
    /// About how many names one step of a walk reads.
    pub(crate) slice: usize,
    /// Indexes given up for want of room.
    pub(crate) refused: Counter,
}

impl Indexes {
    pub(crate) fn charged(account: Arc<Account>) -> Self {
        Self {
            account,
            grants: HashMap::new(),
            changing: HashMap::new(),
            most: MOST,
            slice: crate::watch::walk_slice(SLICE),
            refused: Counter::new(),
        }
    }

    pub(super) fn retain(&mut self, grants: &[Grant]) {
        self.grants
            .retain(|number, _| grants.iter().any(|g| g.number.0 == *number));
        self.settle();
    }

    /// The inodes all indexes hold.
    fn held(&self) -> usize {
        let of_each = self.grants.values().map(|index| index.inodes.len());
        of_each.fold(0, usize::saturating_add)
    }

    /// Give the machine back what no index holds any more.
    fn settle(&self) {
        self.account.indexed(self.held());
    }

    /// Put the inodes in the grant's index, or give it up when it, its
    /// principal or all of them have no room left.
    fn add(&mut self, grant: u64, inodes: &[u64]) {
        let Some(principal) = self.grants.get(&grant).map(|index| index.principal) else {
            return;
        };
        let (mut total, mut own) = (0usize, 0usize);
        for index in self.grants.values() {
            total = total.saturating_add(index.inodes.len());
            if index.principal == principal {
                own = own.saturating_add(index.inodes.len());
            }
        }
        let mut room = index_room(total, own, self.most.saturating_mul(FULL));
        let Some(index) = self.grants.get_mut(&grant) else {
            return;
        };
        if index.state == Walk::Over {
            return;
        }
        for &inode in inodes {
            if index.inodes.contains(&inode) {
                continue;
            }
            total = total.saturating_add(1);
            if room == 0 || index.inodes.len() >= self.most || !self.account.indexed(total) {
                index.hear(Walked::GivenUp);
                self.refused
                    .bump("index_refused", &"a lent folder not indexed");
                self.settle();
                return;
            }
            index.inodes.insert(inode);
            room = room.saturating_sub(1);
        }
    }

    fn of(&self, grant: GrantId, inodes: &[u64]) -> Indexed {
        match self.grants.get(&grant.0) {
            Some(index) => answer(
                index.state == Walk::Complete,
                inodes.iter().any(|i| index.inodes.contains(i)),
            ),
            None => answer(false, false),
        }
    }

    /// Whether the grant's walk has ended, and what its index holds.
    #[cfg(test)]
    pub(crate) fn listed(&self, grant: u64) -> Option<(bool, HashSet<u64>)> {
        let index = self.grants.get(&grant)?;
        Some((index.state == Walk::Complete, index.inodes.clone()))
    }
}

impl Table {
    /// Where a request of `who` on `nodes` is asked, `lost` being the inodes of
    /// those with an empty chain. `giving`: it gives this grant back, and
    /// need not wait for one it goes past.
    pub(super) fn asked_at(
        &mut self,
        who: OwnerId,
        nodes: &[Node],
        lost: &[u64],
        giving: Option<GrantId>,
    ) -> Vec<Node> {
        let grants = &self.server.grants;
        let index: Vec<Indexed> = grants
            .iter()
            .map(|g| {
                let waits = self.waiting.contains(&g.number);
                if giving.is_some_and(|mine| passes(mine, g.number, waits)) {
                    answer(true, false)
                } else {
                    self.indexes.of(g.number, lost)
                }
            })
            .collect();
        let mut asked: Vec<Node> = nodes
            .iter()
            .flat_map(|node| places(node.clone(), grants, &index))
            .collect();
        // What it waited for and nobody holds any more is asked with, so that
        // its wait ends.
        let gone = self.server.waiters.iter().filter(|w| {
            w.who == who
                && !w.node.is_empty()
                && !grants.iter().any(|g| is_covered(&g.node, &w.node))
        });
        asked.extend(gone.map(|w| w.node.clone()));
        asked
    }
}

impl Ownership {
    /// The log gave the inode a name under `grant`.
    pub(crate) fn index_add(&self, grant: GrantId, inode: u64) -> Result<()> {
        lock(&self.table)?.indexes.add(grant.0, &[inode]);
        Ok(())
    }

    /// The log is about to give a name under `grant` a new place: until what
    /// this returns goes, its walk does not end.
    pub(crate) fn index_changing(&self, grant: GrantId) -> Result<Changing<'_>> {
        let mut table = lock(&self.table)?;
        let changing = table.indexes.changing.entry(grant.0).or_default();
        *changing = changing.saturating_add(1);
        Ok(Changing {
            owners: self,
            grant: grant.0,
        })
    }

    /// The log took the inode's last name.
    pub(crate) fn index_remove(&self, grant: GrantId, inode: u64) -> Result<()> {
        if let Some(index) = lock(&self.table)?.indexes.grants.get_mut(&grant.0) {
            index.inodes.remove(&inode);
        }
        Ok(())
    }

    /// The log moved a folder: a walk under way may have passed where it went.
    pub(crate) fn index_folder_moved(&self, grant: GrantId) -> Result<()> {
        if let Some(index) = lock(&self.table)?.indexes.grants.get_mut(&grant.0) {
            index.hear(Walked::FolderMoved);
        }
        Ok(())
    }

    /// Give up the indexes of the grants of `owner` whose folder holds
    /// `folder`, those not begun too; of every one when `folder` is not known.
    pub(crate) fn index_spoil(&self, owner: OwnerId, folder: &Node) -> Result<()> {
        let mut table = lock(&self.table)?;
        let Table {
            server, indexes, ..
        } = &mut *table;
        let under = |g: &&Grant| folder.is_empty() || is_covered(&g.node, folder);
        for grant in server
            .grants
            .iter()
            .filter(|g| g.owner == owner)
            .filter(under)
        {
            let over = Index {
                principal: grant.principal,
                state: walk(Walk::Fresh, Walked::GivenUp, false),
                todo: Vec::new(),
                inodes: HashSet::new(),
            };
            indexes.grants.insert(grant.number.0, over);
        }
        Ok(())
    }

    /// One step of one walk: of `grant`, which has just been made, or of any
    /// that wants one. A walk that fails gives its grant's index up.
    pub(crate) fn build_index(&self, export: &Export, grant: Option<GrantId>) {
        if let Err(status) = self.walk_step(export, grant) {
            crate::report::report(format_args!("a lent folder not indexed: {}", status.0));
        }
    }

    fn walk_step(&self, export: &Export, only: Option<GrantId>) -> Result<()> {
        let Some(mut step) = self.walk_begin(only)? else {
            return Ok(());
        };
        let walked = self.walk_read(export, &mut step);
        self.walk_end(&step, walked)?;
        self.tell_whole(export, &step.grant)
    }

    /// If `grant`'s index is whole and somebody watches: what it lists, against
    /// what a walk of the folder finds. It lists what it did before the walk
    /// or does after it: the log may take a name or give one while the walk
    /// reads. One given up meanwhile is not told.
    fn tell_whole(&self, export: &Export, grant: &Grant) -> Result<()> {
        if !crate::watch::watched() {
            return Ok(());
        }
        let whole = || -> Result<Option<Vec<u64>>> {
            Ok(
                match lock(&self.table)?.indexes.grants.get(&grant.number.0) {
                    Some(index) if index.state == Walk::Complete => {
                        Some(index.inodes.iter().copied().collect())
                    }
                    _ => None,
                },
            )
        };
        let Some(mut listed) = whole()? else {
            return Ok(());
        };
        let folder = export.volume.folder_at(&export.core, &grant.node)?;
        let (mut todo, mut found) = (vec![folder], Vec::new());
        let limits = (usize::MAX, MOST);
        if export
            .volume
            .inodes_in(&export.core, &mut todo, limits, &mut found)?
            && let Some(after) = whole()?
        {
            listed.extend(after);
            crate::watch::tell(&crate::watch::Fact::Indexed {
                owner: grant.owner.0,
                node: &grant.node,
                listed: &listed,
                found: &found,
            });
        }
        Ok(())
    }

    /// Take out the next step of the walk of `only`, or of any grant.
    pub(crate) fn walk_begin(&self, only: Option<GrantId>) -> Result<Option<Step>> {
        let step = {
            let mut table = lock(&self.table)?;
            let Table {
                server, indexes, ..
            } = &mut *table;
            // Only once a file with no known folder was asked about is a walk
            // worth its cost.
            if !self.index_wanted.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let mut picked = None;
            for grant in server
                .grants
                .iter()
                .filter(|g| only.is_none_or(|only| g.number == only))
            {
                let index = indexes.grants.entry(grant.number.0);
                let index = index.or_insert_with(|| Index {
                    principal: grant.principal,
                    state: Walk::Fresh,
                    todo: Vec::new(),
                    inodes: HashSet::new(),
                });
                if !wants_step(index.state) {
                    continue;
                }
                let todo = (index.state == Walk::Waiting).then(|| std::mem::take(&mut index.todo));
                index.hear(Walked::Taken);
                picked = Some((grant.clone(), todo));
                break;
            }
            picked.map(|(grant, todo)| Step {
                grant,
                todo,
                most: indexes.most,
                slice: indexes.slice,
            })
        };
        Ok(step)
    }

    /// Put what a step read in the index, and keep what is still to read.
    pub(crate) fn walk_end(&self, step: &Step, walked: Read) -> Result<()> {
        let number = step.grant.number.0;
        let mut table = lock(&self.table)?;
        let changing = table.indexes.changing.contains_key(&number);
        let Some(index) = table.indexes.grants.get_mut(&number) else {
            return Ok(());
        };
        // Given up meanwhile: what was read is nothing.
        if index.state != Walk::Reading {
            return Ok(());
        }
        let (todo, found) = match walked {
            Ok(Some(walked)) => walked,
            Ok(None) => {
                index.hear(Walked::GivenUp);
                table
                    .indexes
                    .refused
                    .bump("index_refused", &"a lent folder has too many names");
                return Ok(());
            }
            Err(status) => {
                index.hear(Walked::GivenUp);
                return Err(status);
            }
        };
        let what = if todo.is_empty() {
            Walked::Ended
        } else {
            Walked::Left
        };
        index.hear_during(what, changing);
        if !todo.is_empty() {
            crate::watch::tell(&crate::watch::Fact::Walking);
        }
        index.todo = todo;
        table.indexes.add(number, &found);
        Ok(())
    }

    /// Read the next names of a step's folder, without the lock.
    pub(crate) fn walk_read(&self, export: &Export, step: &mut Step) -> Read {
        let (volume, core) = (&export.volume, &export.core);
        let mut found = Vec::new();
        let mut todo = match step.todo.take() {
            Some(todo) => todo,
            None => {
                // A file the holder deleted and still has open has no name
                // under the folder, and is the holder's still.
                for (owner, _, object) in volume.kept_names()? {
                    if OwnerId(owner) == step.grant.owner {
                        found.extend(volume.inode_of(core, object));
                    }
                }
                vec![volume.folder_at(core, &step.grant.node)?]
            }
        };
        let limits = (step.slice, step.most);
        let whole = volume.inodes_in(core, &mut todo, limits, &mut found)?;
        Ok(whole.then_some((todo, found)))
    }
}
