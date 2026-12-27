//! What the name changes of this log say: every place each object it made had,
//! what a name held before an entry took it away, and which of those objects
//! the log removed. FIND asks for the places; `redo` reads the rest. Nothing
//! here looks at the server.
use crate::{ring::Entry, tree::Handle};
use glidenfs_kernels::ownership::{
    NodeId,
    redo::{Class, Name, Touch},
};
use glidenfs_wire::{
    codec::Bytes,
    owner::{Change, New, Object},
};
use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
    io,
};

/// The folder of the names open files keep, which no object handle names.
const HIDDEN: NodeId = NodeId(u64::MAX);

/// An object as a change names it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Obj {
    Held(Handle),
    /// One this log made, by its id.
    Made(u64),
}

impl Obj {
    fn of(object: &Object<'_>) -> io::Result<Self> {
        Ok(match object {
            Object::Held { handle } => Self::Held(Handle(handle.0.try_into().map_err(
                |e: std::array::TryFromSliceError| io::Error::new(io::ErrorKind::InvalidData, e),
            )?)),
            Object::Created { id } => Self::Made(id.0),
        })
    }
}

/// What a CREATE makes, with a link's text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    File,
    Folder,
    Symlink(Box<[u8]>),
    Fifo,
    Socket,
}

impl Kind {
    pub(super) fn of(new: New<'_>) -> Self {
        match new {
            New::File {} => Self::File,
            New::Folder {} => Self::Folder,
            New::Symlink { target } => Self::Symlink(target.0.into()),
            New::Fifo {} => Self::Fifo,
            New::Socket {} => Self::Socket,
        }
    }

    pub(super) fn wire(&self) -> New<'_> {
        match self {
            Self::File => New::File {},
            Self::Folder => New::Folder {},
            Self::Symlink(target) => New::Symlink {
                target: Bytes(target),
            },
            Self::Fifo => New::Fifo {},
            Self::Socket => New::Socket {},
        }
    }
}

/// Where an object may be found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Spot<'e> {
    /// Under a name of the entries.
    Name { folder: Obj, name: &'e [u8] },
    /// The hidden name of this id.
    Kept(u64),
}

/// Which id of the log a name had before an entry that takes it away: what must
/// be found there. `None`: an object the log did not make.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Expect {
    pub(super) from: Option<u64>,
    pub(super) to: Option<u64>,
}

/// What the names say of the ids the log made.
#[derive(Default)]
pub(super) struct History<'e> {
    /// Every place each id had, oldest first.
    pub(super) places: HashMap<u64, Vec<Spot<'e>>>,
    /// By place in the log.
    pub(super) expects: HashMap<u64, Expect>,
    /// Ids with no name left and none kept.
    pub(super) gone: HashSet<u64>,
    /// What each id was made as.
    pub(super) kinds: HashMap<u64, Kind>,
    /// Where the create of each id is.
    pub(super) born: HashMap<u64, u64>,
    /// What [`batch_end`](glidenfs_kernels::ownership::redo::batch_end) sees of
    /// each name change, with its position.
    pub(super) touches: Vec<(u64, Touch)>,
}

/// Go through the name entries with the handles of `resolved` standing for
/// their ids, so that a folder named both ways is one folder.
pub(super) fn history<'e>(
    entries: &'e [Entry],
    resolved: &HashMap<u64, Handle>,
) -> io::Result<History<'e>> {
    let mut walk = Walk {
        resolved,
        by_handle: resolved.iter().map(|(id, h)| (*h, *id)).collect(),
        names: HashMap::new(),
        kept: HashMap::new(),
        history: History::default(),
    };
    for entry in entries {
        let (_, change) = entry.change()?;
        walk.change(entry.stamp.position.0, &change)?;
    }
    Ok(walk.end())
}

/// The names and hidden names the log's ids have, as far as it has been read.
struct Walk<'e, 'r> {
    resolved: &'r HashMap<u64, Handle>,
    by_handle: HashMap<Handle, u64>,
    names: HashMap<(Obj, &'e [u8]), u64>,
    kept: HashMap<u64, u64>,
    history: History<'e>,
}

/// The number [`NodeId`] and [`Name`] give a thing: equal things, equal
/// numbers, and a collision only ends a batch sooner.
fn number(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

impl<'e> Walk<'e, '_> {
    fn normal(&self, object: &Object<'_>) -> io::Result<Obj> {
        Ok(match Obj::of(object)? {
            Obj::Made(id) => self
                .resolved
                .get(&id)
                .map_or(Obj::Made(id), |h| Obj::Held(*h)),
            held => held,
        })
    }

    fn node(&self, object: Obj) -> NodeId {
        NodeId(match object {
            Obj::Held(handle) => number(handle.0),
            Obj::Made(id) => self
                .resolved
                .get(&id)
                .map_or_else(|| number(("made", id)), |h| number(h.0)),
        })
    }

    fn name(&self, folder: Obj, name: &[u8]) -> Name {
        Name {
            folder: self.node(folder),
            name: number(name),
        }
    }

    fn named(&mut self, folder: Obj, name: &'e [u8], id: u64) {
        self.names.insert((folder, name), id);
        let places = self.history.places.entry(id).or_default();
        places.push(Spot::Name { folder, name });
    }

    fn keep(&mut self, keep: u64, id: u64) {
        self.kept.insert(keep, id);
        self.history
            .places
            .entry(id)
            .or_default()
            .push(Spot::Kept(keep));
    }

    fn change(&mut self, at: u64, change: &Change<'e>) -> io::Result<()> {
        let hidden = |id: u64| Name {
            folder: HIDDEN,
            name: id,
        };
        let (mut names, mut objects) = (Vec::new(), Vec::new());
        match change {
            Change::Write { .. } | Change::Setattr { .. } | Change::Skipped {} => return Ok(()),
            Change::Create {
                parent,
                name,
                id,
                new,
                ..
            } => {
                let folder = self.normal(parent)?;
                names.push(self.name(folder, name.0));
                objects.push(NodeId(number(("made", id.0))));
                self.history.kinds.insert(id.0, Kind::of(*new));
                self.history.born.insert(id.0, at);
                self.named(folder, name.0, id.0);
            }
            Change::Rename {
                from,
                old,
                to,
                new,
                keep,
            } => {
                let (from, to) = (self.normal(from)?, self.normal(to)?);
                names.push(self.name(from, old.0));
                names.push(self.name(to, new.0));
                names.extend(keep.map(|k| hidden(k.0)));
                let moved = self.names.remove(&(from, old.0));
                let over = self.names.remove(&(to, new.0));
                let expect = Expect {
                    from: moved,
                    to: over,
                };
                self.history.expects.insert(at, expect);
                if let (Some(over), Some(keep)) = (over, keep) {
                    self.keep(keep.0, over);
                }
                if let Some(moved) = moved {
                    self.named(to, new.0, moved);
                }
            }
            Change::Link {
                object,
                parent,
                name,
            } => {
                let (object, folder) = (self.normal(object)?, self.normal(parent)?);
                names.push(self.name(folder, name.0));
                objects.push(self.node(object));
                let id = match object {
                    Obj::Made(id) => Some(id),
                    Obj::Held(handle) => self.by_handle.get(&handle).copied(),
                };
                if let Some(id) = id {
                    self.named(folder, name.0, id);
                }
            }
            Change::Remove {
                parent, name, keep, ..
            } => {
                let folder = self.normal(parent)?;
                names.push(self.name(folder, name.0));
                names.extend(keep.map(|k| hidden(k.0)));
                let removed = self.names.remove(&(folder, name.0));
                let expect = Expect {
                    from: removed,
                    to: None,
                };
                self.history.expects.insert(at, expect);
                if let (Some(id), Some(keep)) = (removed, keep) {
                    self.keep(keep.0, id);
                }
            }
            Change::Drop { id } => {
                names.push(hidden(id.0));
                self.kept.remove(&id.0);
            }
        }
        let touch = Touch {
            class: Class::Names,
            names,
            objects,
        };
        self.history.touches.push((at, touch));
        Ok(())
    }

    fn end(self) -> History<'e> {
        let alive: HashSet<u64> = self
            .names
            .values()
            .chain(self.kept.values())
            .copied()
            .collect();
        let mut history = self.history;
        history.gone = history
            .places
            .keys()
            .filter(|id| !alive.contains(id))
            .copied()
            .collect();
        history
    }
}
