//! Which inodes lie under each lent folder, so that a plain request on a file
//! with no known folder takes back only the grants that may hold it
//! (`ownership::parents::places`). Built by a walk of the folder's names, at
//! most once per grant, and kept by the changes of the holder's log. Until the
//! walk ends, or for a grant over a cap, the grant is taken back as any other.
//!
//! An inode more than is there costs a take back; one less would let two have
//! the file. So nothing is removed but by the log taking a last name, and what
//! the log cannot account for (a plain request of the holder's that gives a
//! name, a folder moved under the walk) gives the index up for good.
use super::{Ownership, Table};
use crate::{core::ObjectId, export::Export, sync::lock, xdr::Result};
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId, is_covered,
    parents::{Indexed, places},
    server::Grant,
};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::Ordering,
};

/// The most inodes of one index: what a table of 2^18 buckets holds, 2,359,312
/// bytes.
pub(crate) const MOST: usize = 229_376;
/// The most grants of one export indexed at once: 18,874,496 bytes in all.
pub(crate) const INDEXES: usize = 8;
/// About how many names one step of a walk reads.
const SLICE: usize = 16_384;

enum State {
    /// The walk has not begun.
    Fresh,
    /// The folders still to read.
    Waiting(Vec<ObjectId>),
    /// A step of the walk is out: one at a time.
    Reading,
    Complete,
    /// Given up: the grant is taken back as any other.
    Over,
}

struct Index {
    state: State,
    inodes: HashSet<u64>,
}

impl Index {
    fn give_up(&mut self) {
        self.state = State::Over;
        self.inodes = HashSet::new();
    }

    fn add(&mut self, inode: u64, most: usize) {
        if matches!(self.state, State::Over) {
            return;
        }
        self.inodes.insert(inode);
        if self.inodes.len() > most {
            self.give_up();
        }
    }
}

pub(crate) struct Indexes {
    grants: HashMap<u64, Index>,
    pub(crate) most: usize,
}

impl Default for Indexes {
    fn default() -> Self {
        Self {
            grants: HashMap::new(),
            most: MOST,
        }
    }
}

impl Indexes {
    pub(super) fn retain(&mut self, grants: &[Grant]) {
        self.grants
            .retain(|number, _| grants.iter().any(|g| g.number.0 == *number));
    }

    fn live(&self) -> usize {
        let live = |index: &&Index| !matches!(index.state, State::Over);
        self.grants.values().filter(live).count()
    }

    fn of(&self, grant: GrantId, inodes: &[u64]) -> Indexed {
        match self.grants.get(&grant.0) {
            Some(index) if matches!(index.state, State::Complete) => Indexed {
                complete: true,
                holds: inodes.iter().any(|i| index.inodes.contains(i)),
            },
            _ => Indexed {
                complete: false,
                holds: false,
            },
        }
    }
}

impl Table {
    /// Where a request of `who` on `nodes` is asked, `lost` being the inodes of
    /// those with an empty chain.
    pub(super) fn asked_at(&mut self, who: OwnerId, nodes: &[Node], lost: &[u64]) -> Vec<Node> {
        let grants = &self.server.grants;
        let index: Vec<Indexed> = grants
            .iter()
            .map(|g| self.indexes.of(g.number, lost))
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
        let mut table = lock(&self.table)?;
        let most = table.indexes.most;
        if let Some(index) = table.indexes.grants.get_mut(&grant.0) {
            index.add(inode, most);
        }
        Ok(())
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
        if let Some(index) = lock(&self.table)?.indexes.grants.get_mut(&grant.0)
            && matches!(index.state, State::Waiting(_) | State::Reading)
        {
            index.give_up();
        }
        Ok(())
    }

    /// Give up the indexes of every grant of `owner`, those not begun too.
    pub(crate) fn index_spoil(&self, owner: OwnerId) -> Result<()> {
        let mut table = lock(&self.table)?;
        let Table {
            server, indexes, ..
        } = &mut *table;
        for grant in server.grants.iter().filter(|g| g.owner == owner) {
            let over = Index {
                state: State::Over,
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
        let (grant, todo, most) = {
            let mut table = lock(&self.table)?;
            let Table {
                server, indexes, ..
            } = &mut *table;
            // Only once a file with no known folder was asked about is a walk
            // worth its cost.
            if !self.index_wanted.load(Ordering::Relaxed) {
                return Ok(());
            }
            let mut picked = None;
            for grant in server
                .grants
                .iter()
                .filter(|g| only.is_none_or(|only| g.number == only))
            {
                if !indexes.grants.contains_key(&grant.number.0) {
                    if indexes.live() >= INDEXES {
                        continue;
                    }
                    let index = Index {
                        state: State::Fresh,
                        inodes: HashSet::new(),
                    };
                    indexes.grants.insert(grant.number.0, index);
                }
                let Some(index) = indexes.grants.get_mut(&grant.number.0) else {
                    continue;
                };
                let todo = match &mut index.state {
                    State::Fresh => None,
                    State::Waiting(todo) => Some(std::mem::take(todo)),
                    State::Reading | State::Complete | State::Over => continue,
                };
                index.state = State::Reading;
                picked = Some((grant.clone(), todo));
                break;
            }
            let Some((grant, todo)) = picked else {
                return Ok(());
            };
            (grant, todo, indexes.most)
        };
        let walked = self.walk(export, &grant, todo, most);
        let mut table = lock(&self.table)?;
        let Some(index) = table.indexes.grants.get_mut(&grant.number.0) else {
            return Ok(());
        };
        // Given up meanwhile: what was read is nothing.
        if !matches!(index.state, State::Reading) {
            return Ok(());
        }
        let (todo, found) = match walked {
            Ok(Some(walked)) => walked,
            Ok(None) => {
                index.give_up();
                return Ok(());
            }
            Err(status) => {
                index.give_up();
                return Err(status);
            }
        };
        index.state = if todo.is_empty() {
            State::Complete
        } else {
            State::Waiting(todo)
        };
        for inode in found {
            index.add(inode, most);
        }
        Ok(())
    }

    /// The next names under `grant`: what is still to read, and what was found.
    /// `None` for a folder of more names than an index holds.
    fn walk(
        &self,
        export: &Export,
        grant: &Grant,
        todo: Option<Vec<ObjectId>>,
        most: usize,
    ) -> Result<Option<(Vec<ObjectId>, Vec<u64>)>> {
        let (volume, core) = (&export.volume, &export.core);
        let mut found = Vec::new();
        let mut todo = match todo {
            Some(todo) => todo,
            None => {
                // A file the holder deleted and still has open has no name
                // under the folder, and is the holder's still.
                for (owner, _, object) in volume.kept_names()? {
                    if OwnerId(owner) == grant.owner {
                        found.extend(volume.inode_of(core, object));
                    }
                }
                vec![volume.folder_at(core, &grant.node)?]
            }
        };
        let whole = volume.inodes_in(core, &mut todo, (SLICE, most), &mut found)?;
        Ok(whole.then_some((todo, found)))
    }
}
