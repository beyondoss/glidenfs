//! The objects the guest kernel knows, and the names of the folders that have
//! been listed: node ids, attributes with the ring's changes laid over them,
//! lookup counts.
//!
//! A node's record holds its attributes as of the last change that left the
//! ring; what it shows now is memory, rebuilt by laying the ring over the
//! records. Names are memory only. The kernel names a node by our id, so a
//! lookup is recorded before its reply: the count may be too high after a
//! death, never too low.
mod effect;
mod record;
mod served;

pub use record::Handle;
pub use served::native;

use crate::{
    cache,
    kept::{Counts, Kept, Records, Slot},
};
use effect::Role;
use glidenfs_kernels::ownership::parents::{may_claim, vouched};
use glidenfs_kernels::ownership::{GrantId, Node as Chain, NodeId, Position, valid};
use glidenfs_wire::{
    attr::{Attr, FileType, Time},
    owner::{Change, Object},
};
use record::{Loss, NodeRecord};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io,
    sync::Arc,
};

/// The export's root, as FUSE numbers it.
pub const ROOT: NodeId = NodeId(1);
/// Ids of objects made here start here; the rest is the position of the entry
/// that made it, which is never used again, across mounts and boots too.
const MADE: u64 = 1 << 51;
/// What `stat` shows of an object made here, until the server's number is laid
/// over it ([`Tree::refresh`]), is this and its id: never an ext4 number, and
/// exact in a double.
const INO: u64 = 1 << 52;
/// The most folders above a node: a path of `PATH_MAX`.
const DEPTH: usize = 2048;

/// The most names kept after FORGET: far below the node table, for the memory
/// is the guest's.
pub const KEPT_MOST: usize = 1 << 13;
/// Positions of one log fit below this; the count of losses before it goes
/// above, because a log begun after a loss numbers its entries anew.
const LOG: u32 = 41;

/// The id of the object the entry at `position` makes, in the log begun after
/// `losses` losses.
pub fn made(losses: u64, position: Position) -> NodeId {
    NodeId(MADE | (losses % (1 << (51 - LOG))) << LOG | position.0)
}

/// The number an object made here is first shown under.
fn ino(node: NodeId) -> u64 {
    INO | node.0
}

/// What a folder says of one name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Find {
    /// It names this.
    Node(NodeId),
    /// The folder was listed, and does not have it.
    Absent,
    /// The folder's names are not all known.
    Unknown,
}

/// How far the log was with the server when it was asked: its answer has every
/// change up to there, and maybe none after.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    /// Which log: each begins its positions anew.
    log: u64,
    durable: Position,
}

/// What a server's answer did to a node's attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refreshed {
    /// They are the server's now.
    Laid(Attr),
    /// Ours stay: the answer is older than what is known here.
    Kept(Attr),
}

impl Refreshed {
    /// What the node shows.
    pub fn shown(self) -> Attr {
        match self {
            Self::Laid(attr) | Self::Kept(attr) => attr,
        }
    }
}

/// What is known of the names of a node, made by [`Tree::naming`]. A count of
/// links alone does not say it: a file whose names are not known here has no
/// name here and is not deleted, and the server counts the hidden name it
/// keeps a deleted file under for its opens.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Naming {
    /// No name is left and none is given again: only its opens keep it.
    Deleted,
    /// Every name it has is known.
    Named {
        /// The chain of each, as [`Tree::named_chains`] gives them.
        names: Vec<Chain>,
        /// How many the file system says it has; a folder has one.
        links: u32,
    },
    /// It has names that are not known here: these are the ones that are.
    NamesUnknown {
        /// The chain of each that is.
        names: Vec<Chain>,
    },
}

#[derive(Default)]
struct Names {
    by_name: BTreeMap<Arc<[u8]>, NodeId>,
    /// Every name of the folder is here.
    complete: bool,
}

struct Known {
    slot: Slot,
    record: NodeRecord,
    /// How often the kernel was told of it, as [`Tree::counts`] keeps it. May
    /// only be too high.
    lookups: u64,
    /// The record's attributes with the ring over them.
    now: Attr,
    /// The opens of it, by their ids: saying one twice changes nothing, so a
    /// successor may say again what it finds kept.
    opens: BTreeSet<u64>,
    names: Names,
    /// The names the folders here have for this one, so that none is searched
    /// for it: the other side of [`Names::by_name`].
    at: Vec<(NodeId, Arc<[u8]>)>,
    /// The last entry of the log that changed it or, a folder, its names.
    changed: Position,
    /// The grant under which the names of this folder are all here.
    filled: Option<GrantId>,
    /// The grant under which the attributes are the server's and ours.
    fresh: Option<GrantId>,
    /// The text of a symbolic link, once known.
    target: Option<Vec<u8>>,
    /// The kernel was told of it, so there may be a file handle of it: once
    /// unused it is kept, not dropped. An earlier worker's nodes all count.
    told: bool,
}

/// The nodes of one mount.
pub struct Tree {
    records: Records<NodeRecord>,
    /// By record: the lookup counts, kept apart from the records.
    counts: Counts,
    nodes: HashMap<NodeId, Known>,
    by_handle: HashMap<Handle, NodeId>,
    next: u64,
    /// How many logs there have been.
    log: u64,
    /// The nodes the kernel forgot and that are kept, [`KEPT_MOST`] at most.
    kept: HashSet<NodeId>,
}

/// Why the tree could not.
#[derive(Debug)]
pub enum Error {
    /// Every node record is taken.
    Full,
    /// No such node.
    Unknown,
    /// A record could not be read or written.
    Io(io::Error),
}

/// What the tree answers.
pub type Result<T> = std::result::Result<T, Error>;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => f.write_str("every node record is taken"),
            Self::Unknown => f.write_str("no such node"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Carried whole, so that the mount can tell it from an error of a file.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(e) => e,
            refused => Self::other(refused),
        }
    }
}

impl Tree {
    /// Take up the nodes `file` keeps. Their attributes are the records' until
    /// [`Tree::apply`] has laid the ring's entries over them.
    pub fn open(file: &Kept) -> Result<Self> {
        let (records, live) = file.nodes::<NodeRecord>()?;
        let mut tree = Self {
            records,
            counts: file.counts(),
            nodes: HashMap::new(),
            by_handle: HashMap::new(),
            next: ROOT.0 + 1,
            log: 0,
            kept: HashSet::new(),
        };
        for (slot, record) in live {
            if record.id.0 < MADE {
                tree.next = tree.next.max(record.id.0 + 1);
            }
            let lookups = tree.counts.get(slot)?;
            // Forgotten under an earlier worker: kept, as it kept them.
            if lookups == 0 && record.handle.is_some() && record.id != ROOT {
                tree.kept.insert(record.id);
            }
            tree.hold(slot, record, lookups);
            tree.known(record.id)?.told = true;
        }
        Ok(tree)
    }

    fn hold(&mut self, slot: Slot, record: NodeRecord, lookups: u64) {
        if let Some(handle) = record.handle {
            self.by_handle.insert(handle, record.id);
        }
        let known = Known {
            slot,
            record,
            // The kernel knows the root from the mount on.
            lookups: lookups.max(u64::from(record.id == ROOT)),
            now: record.base,
            opens: BTreeSet::new(),
            names: Names::default(),
            at: Vec::new(),
            changed: Position(0),
            filled: None,
            fresh: None,
            target: None,
            told: false,
        };
        self.nodes.insert(record.id, known);
    }

    /// A full table drops what nothing uses, but neither `spare` nor a name of
    /// it: that is the folder being learnt.
    fn keep(&mut self, record: NodeRecord, spare: Option<NodeId>) -> Result<()> {
        let slot = match self.records.insert(&record)? {
            Some(slot) => slot,
            None => {
                self.sweep(spare)?;
                self.records.insert(&record)?.ok_or(Error::Full)?
            }
        };
        // A record is freed only with its count at 0, and a count left higher
        // is allowed: nothing to store.
        self.hold(slot, record, 0);
        Ok(())
    }

    fn known(&mut self, node: NodeId) -> Result<&mut Known> {
        self.nodes.get_mut(&node).ok_or(Error::Unknown)
    }

    /// Change a node's record and keep it.
    fn record(&mut self, node: NodeId, change: impl FnOnce(&mut NodeRecord)) -> Result<()> {
        let known = self.nodes.get_mut(&node).ok_or(Error::Unknown)?;
        let mut record = known.record;
        change(&mut record);
        self.records.write(known.slot, &record)?;
        known.record = record;
        Ok(())
    }

    /// The export's root, once.
    pub fn root(&mut self, handle: Handle, attr: Attr) -> Result<()> {
        if self.nodes.contains_key(&ROOT) {
            return Ok(());
        }
        let record = NodeRecord {
            id: ROOT,
            handle: Some(handle),
            parents: [NodeId(0); 2],
            base: attr,
            laid: Position(0),
            listings: 0,
            listed_under: 0,
            loss: Loss::None,
        };
        self.keep(record, None)
    }

    /// The server says `name` of `folder` is the object of `handle`.
    pub fn learn(
        &mut self,
        folder: NodeId,
        name: &[u8],
        handle: Handle,
        attr: Attr,
    ) -> Result<NodeId> {
        self.learn_sparing(folder, name, handle, attr, None)
    }

    /// [`Tree::learn`] while `folder` is listed: a full table drops no name of
    /// it, or the listing would lose what it had learnt and pass for whole.
    pub fn learn_listed(
        &mut self,
        folder: NodeId,
        name: &[u8],
        handle: Handle,
        attr: Attr,
    ) -> Result<NodeId> {
        self.learn_sparing(folder, name, handle, attr, Some(folder))
    }

    #[allow(clippy::disallowed_macros, reason = "debug builds only")]
    fn learn_sparing(
        &mut self,
        folder: NodeId,
        name: &[u8],
        handle: Handle,
        attr: Attr,
        spare: Option<NodeId>,
    ) -> Result<NodeId> {
        debug_assert!(
            !matches!(self.find(folder, name), Find::Node(node) if self.unanswered(node)),
            "a second node for a name whose create is unanswered"
        );
        let id = self.object(handle, attr, folder, spare)?;
        self.name(folder, name, id)?;
        Ok(id)
    }

    fn name(&mut self, folder: NodeId, name: &[u8], node: NodeId) -> Result<()> {
        let name: Arc<[u8]> = name.into();
        let by_name = &mut self.known(folder)?.names.by_name;
        let had = by_name.insert(Arc::clone(&name), node);
        if had != Some(node) {
            if let Some(had) = had {
                self.drop_name(folder, &name, had);
            }
            self.known(node)?.at.push((folder, name));
        }
        let parents = self.known(node)?.record.parents;
        if !parents.contains(&folder) {
            let free = parents.iter().position(|p| p.0 == 0);
            self.record(node, |record| {
                if let Some(parent) = free.and_then(|i| record.parents.get_mut(i)) {
                    *parent = folder;
                }
            })?;
        }
        Ok(())
    }

    /// Take `name` out of `folder`, and say what it named.
    fn unname(&mut self, folder: NodeId, name: &[u8]) -> Result<Option<NodeId>> {
        let names = &mut self.known(folder)?.names;
        let Some(node) = names.by_name.remove(name) else {
            return Ok(None);
        };
        self.drop_name(folder, name, node);
        self.orphan(folder, node)?;
        Ok(Some(node))
    }

    /// `name`, gone from `folder`'s map, is no longer one of `node`'s.
    fn drop_name(&mut self, folder: NodeId, name: &[u8], node: NodeId) {
        if let Some(known) = self.nodes.get_mut(&node) {
            known.at.retain(|(f, n)| (*f, &**n) != (folder, name));
        }
    }

    /// `folder` was listed under the grant a name of `node` is claimed under:
    /// [`vouched`] says whether the record may still give it.
    pub fn vouch(&mut self, folder: NodeId, node: NodeId) -> Result<()> {
        let Some(known) = self.nodes.get(&node) else {
            return Ok(());
        };
        let listed = known.at.iter().any(|(f, _)| *f == folder);
        let was = known.record.parents;
        let parents = was.map(|parent| NodeId(vouched(parent.0, folder.0, listed)));
        if parents == was {
            return Ok(());
        }
        self.record(node, |record| record.parents = parents)
    }

    /// With no name left for `node` in `folder`, it is no parent of it.
    fn orphan(&mut self, folder: NodeId, node: NodeId) -> Result<()> {
        let named = |known: &Known| known.at.iter().any(|(f, _)| *f == folder);
        if self.nodes.get(&node).is_none_or(named) {
            return Ok(());
        }
        self.record(node, |record| {
            if let Some(parent) = record.parents.iter_mut().find(|p| **p == folder) {
                *parent = NodeId(0);
            }
        })
    }

    /// Every node the kernel may know.
    pub fn every(&self) -> impl Iterator<Item = NodeId> {
        self.nodes.keys().copied()
    }

    /// What `name` of `folder` is.
    pub fn find(&self, folder: NodeId, name: &[u8]) -> Find {
        let Some(known) = self.nodes.get(&folder) else {
            return Find::Unknown;
        };
        match known.names.by_name.get(name) {
            Some(node) => Find::Node(*node),
            None if known.names.complete => Find::Absent,
            None => Find::Unknown,
        }
    }

    /// The names known for `node`, whether or not their folders are listed.
    pub fn names_of(&self, node: NodeId) -> impl Iterator<Item = (NodeId, &[u8])> {
        let at = self
            .nodes
            .get(&node)
            .into_iter()
            .flat_map(|known| &known.at);
        at.map(|(folder, name)| (*folder, &**name))
    }

    /// Where `node` may be looked for at the server: its names here, by the
    /// handles of their folders, and the handles of every folder it is known to
    /// be in. A folder need not be listed: one node dropped from it leaves it
    /// unlisted, and what it names is there still.
    pub fn seen_at(&self, node: NodeId) -> (Vec<(Handle, Vec<u8>)>, Vec<Handle>) {
        let names = self
            .names_of(node)
            .filter_map(|(folder, name)| Some((self.handle(folder)?, name.to_vec())));
        let folders = self
            .folders(node)
            .into_iter()
            .filter_map(|folder| self.handle(folder));
        (names.collect(), folders.collect())
    }

    /// The names of a listed folder, in order.
    pub fn names(&self, folder: NodeId) -> Option<impl Iterator<Item = (&[u8], NodeId)>> {
        let names = &self.nodes.get(&folder)?.names;
        let all = || names.by_name.iter().map(|(n, id)| (&**n, *id));
        names.complete.then(all)
    }

    /// Whether every name of `folder` is here, as of `grant`.
    pub fn is_filled(&self, folder: NodeId, grant: GrantId) -> bool {
        let known = self.nodes.get(&folder);
        known.is_some_and(|k| k.filled == Some(grant) && k.names.complete)
    }

    /// Made here, and the server's handle for it has not come.
    fn unanswered(&self, node: NodeId) -> bool {
        let known = self.nodes.get(&node);
        known.is_some_and(|k| k.record.id.0 >= MADE && k.record.handle.is_none())
    }

    /// Whether `folder` names something made here that the server has not yet
    /// answered for: it is not to be listed from the server until then.
    pub fn has_unanswered(&self, folder: NodeId) -> bool {
        let known = self.nodes.get(&folder);
        known.is_some_and(|k| k.names.by_name.values().any(|n| self.unanswered(*n)))
    }

    /// Forget the names of `folder`, before they are all learnt again. Returns
    /// the nodes they named.
    #[allow(clippy::disallowed_macros, reason = "debug builds only")]
    pub fn refill(&mut self, folder: NodeId) -> Result<Vec<NodeId>> {
        // One forgotten here would be learnt again as a second node.
        debug_assert!(
            !self.has_unanswered(folder),
            "a folder is listed anew while a create in it is unanswered"
        );
        let known = self.known(folder)?;
        known.names.complete = false;
        let names = std::mem::take(&mut known.names.by_name);
        for (name, node) in &names {
            self.drop_name(folder, name, *node);
        }
        let named: Vec<NodeId> = names.into_values().collect();
        for &node in &named {
            self.orphan(folder, node)?;
        }
        Ok(named)
    }

    /// Every name of `folder` is here: it was listed, or made, under `grant`.
    pub fn filled(&mut self, folder: NodeId, grant: GrantId) -> Result<()> {
        let known = self.known(folder)?;
        known.names.complete = true;
        known.filled = Some(grant);
        Ok(())
    }

    /// Whether the attributes of `node` were taken or made under `grant`.
    pub fn is_fresh(&self, node: NodeId, grant: GrantId) -> bool {
        self.nodes
            .get(&node)
            .is_some_and(|k| may_claim(k.fresh, grant))
    }

    /// The attributes of `node` are right under `grant`.
    pub fn fresh(&mut self, node: NodeId, grant: GrantId) -> Result<()> {
        self.known(node)?.fresh = Some(grant);
        Ok(())
    }

    /// The text of the symbolic link `node`, if it is known.
    pub fn target(&self, node: NodeId) -> Option<&[u8]> {
        self.nodes.get(&node)?.target.as_deref()
    }

    /// The server's text of the symbolic link `node`.
    pub fn set_target(&mut self, node: NodeId, target: Vec<u8>) -> Result<()> {
        self.known(node)?.target = Some(target);
        Ok(())
    }

    /// The node the server's `handle` names, if one is known.
    pub fn node_of(&self, handle: Handle) -> Option<NodeId> {
        self.by_handle.get(&handle).copied()
    }

    /// Our chain of the folder the server lends, when asked for `asked`: that
    /// folder or one above it, told by the fileids from the export's root to
    /// it. A fileid is used again once its object is gone, so it names none
    /// alone: the folder is found by the handle asked with, and each folder
    /// down to the lent one must have the fileid the server says. None: what
    /// is lent is no folder known here.
    pub fn lent(&self, asked: Handle, fileids: &[u64]) -> Option<Chain> {
        let chain = self.chains(*self.by_handle.get(&asked)?);
        let mut chain = chain.into_iter().next()?;
        let fileid = |node: &NodeId| Some(self.nodes.get(node)?.record.base.fileid);
        let root = fileid(&ROOT)?;
        // A folder above the mount's root covers all of it.
        let at = fileids.iter().position(|id| *id == root);
        let below = at.and_then(|at| fileids.get(at + 1..)).unwrap_or_default();
        let ours = chain.get(1..=below.len())?;
        let same = ours
            .iter()
            .zip(below)
            .all(|(node, id)| fileid(node) == Some(*id));
        chain.truncate(below.len() + 1);
        same.then_some(chain)
    }

    /// The folder that names `node`, the first of them.
    pub fn parent(&self, node: NodeId) -> Option<NodeId> {
        let [first, second] = self.nodes.get(&node)?.record.parents;
        [first, second].into_iter().find(|p| p.0 != 0)
    }

    /// The chain of each name of `node` that is known: two names in one folder
    /// are its chain twice.
    pub fn named_chains(&self, node: NodeId) -> Vec<Chain> {
        let chains = self.chains(node);
        // An object with one name is in one folder once.
        let Some(known) = self.nodes.get(&node).filter(|k| k.now.links > 1) else {
            return chains;
        };
        let mut all = Vec::new();
        for chain in chains {
            let folder = chain.len().checked_sub(2).and_then(|at| chain.get(at));
            let names = known.at.iter().filter(|(f, _)| Some(f) == folder).count();
            all.extend(std::iter::repeat_n(chain, names.max(1)));
        }
        all
    }

    /// Whether `node` is [`Naming::Deleted`], for who needs no more: its names
    /// are not looked at.
    pub fn deleted(&self, node: NodeId) -> Option<bool> {
        self.nodes.get(&node).map(|known| known.now.links == 0)
    }

    /// What is known of the names of `node`; none for a node not known.
    pub fn naming(&self, node: NodeId) -> Option<Naming> {
        if self.deleted(node)? {
            return Some(Naming::Deleted);
        }
        let attr = self.nodes.get(&node)?.now;
        // A folder's other links are the folders in it, not names of it.
        let links = match attr.kind {
            FileType::Directory => 1,
            _ => attr.links,
        };
        let names = self.named_chains(node);
        Some(if (names.len() as u64) < u64::from(links) {
            Naming::NamesUnknown { names }
        } else {
            Naming::Named { names, links }
        })
    }

    /// What `node` shows now.
    pub fn attr(&self, node: NodeId) -> Option<Attr> {
        self.nodes.get(&node).map(|known| known.now)
    }

    /// The number `stat` shows of `node`.
    pub fn number(&self, node: NodeId) -> u64 {
        self.nodes
            .get(&node)
            .map_or_else(|| ino(node), |known| known.now.fileid)
    }

    /// The server's handle of `node`, if it has one.
    pub fn handle(&self, node: NodeId) -> Option<Handle> {
        self.nodes.get(&node)?.record.handle
    }

    fn lookup_object(&self, object: Object<'_>) -> Option<NodeId> {
        match object {
            Object::Held { handle } => {
                let handle = Handle(handle.0.try_into().ok()?);
                self.by_handle.get(&handle).copied()
            }
            Object::Created { id } => Some(NodeId(id.0)),
        }
    }

    /// The chain from the root to `node` through `folder`, one of its parents.
    fn chain_through(&self, node: NodeId, folder: NodeId) -> Option<Chain> {
        let mut chain = vec![node];
        let mut at = folder;
        while at.0 != 0 && chain.len() <= DEPTH {
            chain.push(at);
            at = self.nodes.get(&at)?.record.parents[0];
        }
        chain.reverse();
        (chain.first() == Some(&ROOT)).then_some(chain)
    }

    /// Every name of `node` as the ownership kernels take one: the chain from
    /// the root, itself last. A name whose folders are not all known is left
    /// out, so that the count of names says it is not held.
    pub fn chains(&self, node: NodeId) -> Vec<Chain> {
        let Some(known) = self.nodes.get(&node) else {
            return Vec::new();
        };
        if node == ROOT {
            return vec![vec![ROOT]];
        }
        let parents = known.record.parents.into_iter().filter(|p| p.0 != 0);
        parents
            .filter_map(|folder| self.chain_through(node, folder))
            .collect()
    }

    /// The server says `name` of `folder` is gone.
    pub fn removed(&mut self, folder: NodeId, name: &[u8]) -> Result<()> {
        if self.nodes.contains_key(&folder) {
            self.unname(folder, name)?;
        }
        Ok(())
    }

    /// The server moved `old` of `from` to `new` of `to`.
    pub fn renamed(&mut self, from: NodeId, old: &[u8], to: NodeId, new: &[u8]) -> Result<()> {
        let moved = match self.nodes.contains_key(&from) {
            true => self.unname(from, old)?,
            false => None,
        };
        if !self.nodes.contains_key(&to) {
            return Ok(());
        }
        self.unname(to, new)?;
        match moved {
            Some(node) if self.nodes.contains_key(&node) => self.name(to, new, node),
            _ => Ok(()),
        }
    }

    /// What to keep before the server is asked, with the log durable there up
    /// to `durable`.
    pub fn mark(&self, durable: Position) -> Mark {
        Mark {
            log: self.log,
            durable,
        }
    }

    /// Whether `node` was changed in a way an answer asked at `mark` may not
    /// have. The rule of the log's bytes: an entry the server did not hold
    /// then is still where they come from.
    pub fn changed_since(&self, node: NodeId, mark: Mark) -> bool {
        mark.log != self.log
            || self
                .nodes
                .get(&node)
                .is_some_and(|known| valid::is_source(known.changed, Some(mark.durable)))
    }

    /// Whether the log was replaced since `mark`: a node kept over an answer
    /// asked then may be older than the answer, and only a new one tells.
    pub fn relogged(&self, mark: Mark) -> bool {
        mark.log != self.log
    }

    /// Lay the server's answer over `node`, unless it was asked before a change
    /// made here, or the node is already up to date under `held`, the grant it
    /// is held under now. Shown to the guest kernel so that it notices a
    /// change, which it does only by size or mtime.
    ///
    /// The inode number laid is the server's, the one every other sandbox
    /// shows. An object made here keeps its own only while a program holds it
    /// (`open` asks the mount): programs take a number for the file it names
    /// (`SQLite` shares its locks by it), so it does not move under an open.
    pub fn refresh(
        &mut self,
        node: NodeId,
        server: Attr,
        mark: Mark,
        held: Option<GrantId>,
        open: impl FnOnce() -> bool,
    ) -> Result<Refreshed> {
        let stale = self.changed_since(node, mark);
        let known = self.nodes.get(&node).ok_or(Error::Unknown)?;
        if stale || held.is_some_and(|grant| known.fresh == Some(grant)) {
            return Ok(Refreshed::Kept(known.now));
        }
        let told = |a: &Attr| cache::Told {
            change: a.change,
            size: a.size,
            mtime: a.modified,
        };
        let before = (known.lookups > 0).then(|| told(&known.record.base));
        let ours = known.record.base.fileid;
        // A folder's number is the server's at once: a grant is found by it.
        let held_open = server.fileid != ours
            && server.kind != FileType::Directory
            && (!known.opens.is_empty() || open());
        // A file without a name never has one again. The server keeps one
        // that is open here under a name of its own, and counts that.
        let links = match self.deleted(node) {
            Some(true) => 0,
            Some(false) | None => server.links,
        };
        let shown = Attr {
            fileid: if held_open { ours } else { server.fileid },
            modified: cache::shown(before, told(&server)).mtime,
            links,
            ..server
        };
        if known.record.base != shown {
            self.record(node, |record| record.base = shown)?;
        }
        self.known(node)?.now = shown;
        Ok(Refreshed::Laid(shown))
    }

    /// The server has read some of `node` for this mount, asked at `mark`:
    /// show the atime its `relatime` is sure to have reached. Nothing is
    /// logged, and nothing is shown of a node with a change the server did not
    /// hold then: it may not have moved it.
    pub fn read_at_server(&mut self, node: NodeId, mark: Mark) -> Result<()> {
        if self.changed_since(node, mark) {
            return Ok(());
        }
        let Some(known) = self.nodes.get(&node) else {
            return Ok(());
        };
        let atime = effect::atime_after_read(&known.now);
        if atime == known.now.accessed {
            return Ok(());
        }
        self.record(node, |record| record.base.accessed = atime)?;
        self.known(node)?.now.accessed = atime;
        Ok(())
    }

    /// The node `handle` names, if the kernel was told of one.
    pub fn of_handle(&self, handle: Handle) -> Option<NodeId> {
        self.by_handle.get(&handle).copied()
    }

    /// Whether no node is kept: the memory file is new.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Changes were lost: nothing they showed is so. Names and attributes are
    /// the server's to say again.
    pub fn forget_unsent(&mut self) {
        for known in self.nodes.values_mut() {
            known.names = Names::default();
            known.at.clear();
            known.now = known.record.base;
            known.changed = Position(0);
        }
        self.log += 1;
    }

    /// A new log numbers its entries from wherever the server says: no record
    /// has seen any of them.
    pub fn new_log(&mut self) -> Result<()> {
        self.log += 1;
        self.nodes
            .values_mut()
            .for_each(|known| known.changed = Position(0));
        let laid: Vec<NodeId> = self
            .nodes
            .values()
            .filter(|known| known.record.laid > Position(0))
            .map(|known| known.record.id)
            .collect();
        for node in laid {
            self.record(node, |record| record.laid = Position(0))?;
        }
        Ok(())
    }

    /// A change of `node` will not be made. Of a node no longer here there is
    /// nobody to tell.
    pub fn lose(&mut self, node: NodeId) -> Result<()> {
        match self.nodes.get(&node) {
            Some(known) if known.record.loss != Loss::Unseen => {
                self.record(node, |record| record.loss = Loss::Unseen)
            }
            _ => Ok(()),
        }
    }

    /// `change` of `node` will not be made: it is told of, and so is each
    /// folder whose names it changes. One the server never named may have
    /// nothing to open again, so its folders are told in its place, as are
    /// those of a change that cannot be read (`None`).
    /// `touched` gets every node told of.
    pub fn lose_change(
        &mut self,
        node: NodeId,
        change: Option<Change<'_>>,
        touched: &mut HashSet<NodeId>,
    ) -> Result<()> {
        let unread = change.is_none();
        let of = match change {
            Some(change) => self.roles(node, &change),
            None => vec![(node, Role::Object)],
        };
        for (node, _) in of {
            self.lose(node)?;
            touched.insert(node);
            if unread || self.handle(node).is_none() {
                self.lose_in_folders(node, touched)?;
            }
        }
        Ok(())
    }

    /// Tell each folder that names `node`, and up past folders the server never
    /// named.
    fn lose_in_folders(&mut self, node: NodeId, touched: &mut HashSet<NodeId>) -> Result<()> {
        let mut at = node;
        for _ in 0..DEPTH {
            let Some(known) = self.nodes.get(&at) else {
                break;
            };
            for folder in known.record.parents.into_iter().filter(|p| p.0 != 0) {
                self.lose(folder)?;
                touched.insert(folder);
            }
            match self.parent(at) {
                Some(folder) if self.handle(folder).is_none() => at = folder,
                _ => break,
            }
        }
        Ok(())
    }

    /// Whether the request `unique` is told that a change of `node` was lost:
    /// the first to ask is, and no other but its own rerun (`again`).
    pub fn told(&mut self, node: NodeId, unique: u64, again: bool) -> Result<bool> {
        match self.nodes.get(&node).map(|known| known.record.loss) {
            Some(Loss::Unseen) => {
                self.record(node, |record| record.loss = Loss::Told(unique))?;
                Ok(true)
            }
            Some(Loss::Told(of)) => Ok(again && of == unique),
            Some(Loss::None) | None => Ok(false),
        }
    }

    /// Record that the kernel is being told of `node`, before the reply.
    pub fn looked_up(&mut self, node: NodeId) -> Result<()> {
        self.kept.remove(&node);
        let known = self.nodes.get_mut(&node).ok_or(Error::Unknown)?;
        known.told = true;
        known.lookups = known.lookups.saturating_add(1);
        self.counts.set(known.slot, known.lookups)?;
        Ok(())
    }

    /// FORGET: the kernel drops `count` of what it was told.
    pub fn forget(&mut self, node: NodeId, count: u64) -> Result<()> {
        let known = self.nodes.get_mut(&node).ok_or(Error::Unknown)?;
        known.lookups = known.lookups.saturating_sub(count);
        self.counts.set(known.slot, known.lookups)?;
        Ok(())
    }

    /// FORGET left `node` unused: keep it, so that a file handle of it opens,
    /// and count it. One with no name left is dropped. Past [`KEPT_MOST`] they
    /// are swept, and a folder that loses a name so is listed again when next
    /// looked in.
    pub fn keep_forgotten(&mut self, node: NodeId) -> Result<()> {
        let known = self.nodes.get(&node);
        if known.is_some_and(|known| self.unused(node, known)) {
            if self.deleted(node) == Some(true) {
                self.evict(node)?;
                return Ok(());
            }
            self.kept.insert(node);
            if self.kept.len() > KEPT_MOST {
                self.sweep(None)?;
            }
        }
        Ok(())
    }

    /// Whether the kernel was ever told of `node`.
    pub fn was_told(&self, node: NodeId) -> bool {
        self.nodes.get(&node).is_some_and(|known| known.told)
    }

    /// The server's handle of a node whose id was counted here, not made from
    /// the log: it has had it since its first reply.
    pub fn counted_handle(&self, node: NodeId) -> Option<Handle> {
        (node.0 < MADE).then(|| self.handle(node)).flatten()
    }

    /// Whether `node` may be forgotten: not one the kernel knows, a program
    /// has open, the ring still says something of, or one with a loss nobody
    /// has heard of, which a later lookup of its handle must find. One made
    /// here without a handle yet, or showing more than its record, is the
    /// last.
    fn unused(&self, node: NodeId, known: &Known) -> bool {
        node != ROOT
            && known.lookups == 0
            && known.opens.is_empty()
            && known.record.loss != Loss::Unseen
            && known.record.handle.is_some()
            && known.now == known.record.base
    }

    /// Every node that nothing uses.
    pub fn unused_nodes(&self) -> Vec<NodeId> {
        let unused = |(node, known): &(&NodeId, &Known)| self.unused(**node, known);
        self.nodes.iter().filter(unused).map(|(n, _)| *n).collect()
    }

    /// Whether a forgotten `node` is still to be kept: a folder with names
    /// here, or a node that is, or is named in, a folder listed under the grant
    /// `lent` says it is under now.
    pub fn wanted(&self, node: NodeId, lent: impl Fn(NodeId) -> Option<GrantId>) -> bool {
        let Some(known) = self.nodes.get(&node) else {
            return false;
        };
        let listed = |folder: NodeId| {
            self.nodes
                .get(&folder)
                .is_some_and(|k| k.names.complete && k.filled.is_some() && k.filled == lent(folder))
        };
        !known.names.by_name.is_empty()
            || listed(node)
            || known.at.iter().any(|(folder, _)| listed(*folder))
    }

    /// The folders that have a name or a record of `node`.
    pub fn folders(&self, node: NodeId) -> Vec<NodeId> {
        let Some(known) = self.nodes.get(&node) else {
            return Vec::new();
        };
        let named = known.at.iter().map(|(folder, _)| *folder);
        let parents = known.record.parents.into_iter().filter(|p| p.0 != 0);
        named.chain(parents).collect()
    }

    /// Every record is taken: drop those that were forgotten, kept names among
    /// them, but not `spare` or a name of it. A folder of a node that stays,
    /// stays.
    fn sweep(&mut self, spare: Option<NodeId>) -> Result<()> {
        let parents: HashSet<NodeId> = self
            .nodes
            .values()
            .flat_map(|known| known.record.parents)
            .collect();
        let unused: Vec<NodeId> = self
            .nodes
            .iter()
            .filter(|(node, known)| {
                let spared = Some(**node) == spare
                    || known.at.iter().any(|(folder, _)| Some(*folder) == spare);
                !spared && !parents.contains(node) && self.unused(**node, known)
            })
            .map(|(node, _)| *node)
            .collect();
        for node in unused {
            self.evict(node)?;
        }
        Ok(())
    }

    /// Drop a node nothing uses: its folders are then not fully listed.
    pub fn evict(&mut self, node: NodeId) -> Result<bool> {
        let Some(known) = self.nodes.get(&node) else {
            return Ok(false);
        };
        if !self.unused(node, known) {
            return Ok(false);
        }
        let Known {
            slot,
            record,
            changed,
            ..
        } = *known;
        self.records.remove(slot)?;
        self.kept.remove(&node);
        let at = self.nodes.remove(&node).map(|known| known.at);
        let at = at.unwrap_or_default();
        if let Some(handle) = record.handle {
            self.by_handle.remove(&handle);
        }
        let folders = at.iter().map(|(folder, _)| *folder);
        for folder in record.parents.into_iter().chain(folders) {
            if let Some(folder) = self.nodes.get_mut(&folder) {
                // What it knew of its last change goes with it, so the
                // folder keeps that: an older answer for the name is not to
                // be learnt as new.
                folder.changed = folder.changed.max(changed);
                folder.names.complete = false;
            }
        }
        for (folder, name) in at {
            if let Some(folder) = self.nodes.get_mut(&folder) {
                folder.names.by_name.remove(&name);
            }
        }
        Ok(true)
    }

    /// A directory handle that keeps a listing is about to be answered.
    pub fn listing_opened(&mut self, node: NodeId) -> Result<()> {
        self.record(node, |record| {
            record.listings = record.listings.saturating_add(1)
        })
    }

    /// Such a handle was released.
    pub fn listing_closed(&mut self, node: NodeId) -> Result<()> {
        self.record(node, |record| {
            record.listings = record.listings.saturating_sub(1)
        })
    }

    /// The kept listing of `node` was read anew under `grant`.
    pub fn listing_read(&mut self, node: NodeId, grant: GrantId) -> Result<()> {
        if self.listed_under(node) == Some(grant) {
            return Ok(());
        }
        self.record(node, |record| record.listed_under = grant.0)
    }

    /// The grant under which `node`'s listing was last read anew.
    pub fn listed_under(&self, node: NodeId) -> Option<GrantId> {
        let under = self.nodes.get(&node)?.record.listed_under;
        (under > 0).then_some(GrantId(under))
    }

    /// Whether a handle that keeps a listing of `node` may be open.
    pub fn has_listing(&self, node: NodeId) -> bool {
        self.nodes
            .get(&node)
            .is_some_and(|known| known.record.listings > 0)
    }

    /// The folders at or below `top` of which a kept listing may be open.
    pub fn listings_under(&self, top: &[NodeId]) -> impl Iterator<Item = NodeId> {
        self.nodes
            .values()
            .filter(|known| known.record.listings > 0)
            .map(|known| known.record.id)
            .filter(move |node| {
                let chains = self.chains(*node);
                chains.iter().any(|chain| chain.starts_with(top))
            })
    }

    /// A program opened `node`, as the open `id`.
    pub fn opened(&mut self, node: NodeId, id: u64) -> Result<()> {
        self.known(node)?.opens.insert(id);
        Ok(())
    }

    /// A program closed it. True: it has no name left and this was its last
    /// open, so the server's hidden copy may be dropped.
    pub fn closed(&mut self, node: NodeId, id: u64) -> Result<bool> {
        let known = self.known(node)?;
        known.opens.remove(&id);
        let last = known.opens.is_empty();
        Ok(last && self.deleted(node) == Some(true))
    }

    /// Whether a change that takes `node`'s last name must have it kept.
    pub fn keeps(&self, node: NodeId) -> bool {
        self.nodes.get(&node).is_some_and(|known| {
            !known.opens.is_empty()
                && (known.now.links == 1 || known.now.kind == FileType::Directory)
        })
    }

    /// The server's handle of an object made here has come.
    pub fn handled(&mut self, node: NodeId, handle: Handle) -> Result<()> {
        if let Some(had) = self.handle(node) {
            self.by_handle.remove(&had);
        }
        self.record(node, |record| record.handle = Some(handle))?;
        self.by_handle.insert(handle, node);
        Ok(())
    }

    /// The objects `change` is about, and what each has to do with it. `object`
    /// is the entry's: what is written, set, moved, linked or removed.
    fn roles(&self, object: NodeId, change: &Change<'_>) -> Vec<(NodeId, Role)> {
        let folder = self
            .nodes
            .get(&object)
            .is_some_and(|k| k.now.kind == FileType::Directory);
        let counted = i8::from(folder);
        let role = |folder: Object<'_>, folders| {
            self.lookup_object(folder)
                .map(|id| (id, Role::Folder { folders }))
        };
        let folders = match *change {
            // One folder once: laid on its record, it takes one role.
            Change::Rename { from, to, .. }
                if self.lookup_object(from) == self.lookup_object(to) =>
            {
                [role(from, 0), None]
            }
            Change::Rename { from, to, .. } => [role(from, -counted), role(to, counted)],
            Change::Link { parent, .. } => [role(parent, 0), None],
            Change::Remove {
                parent, directory, ..
            } => [role(parent, -i8::from(directory)), None],
            Change::Create { parent, new, .. } => {
                let made = matches!(new, glidenfs_wire::owner::New::Folder {});
                [role(parent, i8::from(made)), None]
            }
            Change::Write { .. }
            | Change::Setattr { .. }
            | Change::Drop { .. }
            | Change::Skipped {} => [None, None],
        };
        let mut all = vec![(object, Role::Object)];
        all.extend(folders.into_iter().flatten());
        all
    }

    /// Show the change the ring holds at `position`: attributes, and names. A
    /// node whose record already has it keeps its attributes.
    pub fn apply(
        &mut self,
        position: Position,
        object: NodeId,
        time: Time,
        change: &Change<'_>,
    ) -> Result<()> {
        if let Change::Create {
            parent,
            name,
            new,
            mode,
            uid,
            gid,
            ..
        } = *change
        {
            let folder = self.lookup_object(parent).ok_or(Error::Unknown)?;
            if !self.nodes.contains_key(&object) {
                let base = effect::made(ino(object), new, mode, uid, gid, time);
                let record = NodeRecord {
                    id: object,
                    handle: None,
                    parents: [folder, NodeId(0)],
                    base,
                    laid: Position(0),
                    listings: 0,
                    listed_under: 0,
                    loss: Loss::None,
                };
                self.keep(record, None)?;
                // Nothing made here has names the tree does not know.
                self.known(object)?.names.complete = true;
            }
            // Text is memory: one kept from an earlier worker has lost it.
            if let glidenfs_wire::owner::New::Symlink { target } = new {
                self.known(object)?.target = Some(target.0.to_vec());
            }
            self.name(folder, name.0, object)?;
        }
        for (node, role) in self.roles(object, change) {
            if let Some(known) = self.nodes.get_mut(&node) {
                known.changed = position;
                // The new node's attributes are already those made.
                if known.record.laid < position
                    && !(matches!(change, Change::Create { .. }) && node == object)
                {
                    known.now = effect::after(known.now, role, change, time);
                }
            }
        }
        match *change {
            Change::Rename {
                from, old, to, new, ..
            } => {
                let (from, to) = (self.lookup_object(from), self.lookup_object(to));
                if let Some(from) = from {
                    self.unname(from, old.0)?;
                }
                if let Some(to) = to {
                    let over = self.unname(to, new.0)?;
                    if let Some(known) = over.and_then(|over| self.nodes.get_mut(&over)) {
                        // A folder has one name: under another, nothing names
                        // it, and the folder it was in has one folder fewer.
                        let folder = known.now.kind == FileType::Directory;
                        known.now = effect::replaced(known.now, time);
                        known.changed = position;
                        if folder && let Some(into) = self.nodes.get_mut(&to) {
                            into.now.links = into.now.links.saturating_sub(1);
                        }
                    }
                    self.name(to, new.0, object)?;
                }
            }
            Change::Link { parent, name, .. } => {
                if let Some(folder) = self.lookup_object(parent) {
                    self.name(folder, name.0, object)?;
                }
            }
            Change::Remove { parent, name, .. } => {
                if let Some(folder) = self.lookup_object(parent) {
                    self.unname(folder, name.0)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The entry at `position` leaves the ring: its attributes go into the
    /// records, before it is unlinked. Laid twice, it counts once.
    pub fn lay(
        &mut self,
        position: Position,
        object: NodeId,
        time: Time,
        change: &Change<'_>,
    ) -> Result<()> {
        for (node, role) in self.roles(object, change) {
            let creation = matches!(change, Change::Create { .. }) && node == object;
            self.lay_on(node, position, |base| match creation {
                true => base,
                false => effect::after(base, role, change, time),
            })?;
        }
        Ok(())
    }

    /// [`Tree::lay`] of a write of the bytes `offset..end`, which is all of it
    /// that the record takes.
    pub fn lay_write(
        &mut self,
        position: Position,
        object: NodeId,
        time: Time,
        offset: u64,
        end: u64,
    ) -> Result<()> {
        self.lay_on(object, position, |base| {
            effect::written(base, offset, end, time)
        })
    }

    fn lay_on(
        &mut self,
        node: NodeId,
        position: Position,
        after: impl FnOnce(Attr) -> Attr,
    ) -> Result<()> {
        let known = self.nodes.get(&node);
        if known.is_none_or(|known| known.record.laid >= position) {
            return Ok(());
        }
        self.record(node, |record| {
            record.base = after(record.base);
            record.laid = position;
        })
    }
}

#[cfg(test)]
mod tests;
