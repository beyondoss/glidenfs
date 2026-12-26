//! The name changes of a holder's log: what it sends after a restart, where
//! they put each object it made, and what each says to `redo`. Nothing here
//! looks at the disk.
use crate::{
    core::ObjectId,
    status::{BADHANDLE, INVAL},
    xdr::Result,
};
use glidenfs_kernels::ownership::{
    CAP_BYTES, NodeId,
    redo::{Class, Name, Touch},
};
use glidenfs_wire::owner as wire;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    hash::{DefaultHasher, Hash, Hasher},
};

/// The folder of the names open files keep, which no object handle names.
const HIDDEN: NodeId = NodeId(u64::MAX);

/// The number [`NodeId`] and [`Name`] give a thing: equal things, equal
/// numbers, and a collision only ends a batch sooner.
fn number(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// An object as a change names it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Obj {
    /// One the holder has the handle of.
    Held(ObjectId),
    /// One the holder made, by its id.
    Made(u64),
}

impl Obj {
    fn parse(object: wire::Object<'_>) -> Result<Self> {
        Ok(match object {
            wire::Object::Held { handle } => Self::Held(ObjectId::new(handle.0).ok_or(BADHANDLE)?),
            wire::Object::Created { id } => Self::Made(id.0),
        })
    }
}

/// What a CREATE makes: how a repeat tells its object from another.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    File,
    Folder,
    /// By its target's digest: what is kept of a log once its names are
    /// looked up is kept for as long as the log, and holds no text of them.
    Symlink(blake3::Hash),
    Fifo,
    Socket,
}

/// One change of names.
#[derive(Clone, Debug)]
pub(crate) enum NameChange {
    Create {
        parent: Obj,
        name: Box<[u8]>,
        id: u64,
        kind: Kind,
    },
    Rename {
        from: Obj,
        old: Box<[u8]>,
        to: Obj,
        new: Box<[u8]>,
        keep: Option<u64>,
    },
    Link {
        object: Obj,
        parent: Obj,
        name: Box<[u8]>,
    },
    Remove {
        parent: Obj,
        name: Box<[u8]>,
        keep: Option<u64>,
    },
    Drop {
        id: u64,
    },
}

impl NameChange {
    /// `None` for a change of data or attributes.
    pub(crate) fn of(change: &wire::Change<'_>) -> Result<Option<Self>> {
        use wire::Change as C;
        Ok(Some(match *change {
            C::Write { .. } | C::Setattr { .. } | C::Skipped {} => return Ok(None),
            C::Create {
                parent,
                name,
                id,
                new,
                ..
            } => Self::Create {
                parent: Obj::parse(parent)?,
                name: name.0.into(),
                id: id.0,
                kind: match new {
                    wire::New::File {} => Kind::File,
                    wire::New::Folder {} => Kind::Folder,
                    wire::New::Symlink { target } => Kind::Symlink(blake3::hash(target.0)),
                    wire::New::Fifo {} => Kind::Fifo,
                    wire::New::Socket {} => Kind::Socket,
                },
            },
            C::Rename {
                from,
                old,
                to,
                new,
                keep,
            } => Self::Rename {
                from: Obj::parse(from)?,
                old: old.0.into(),
                to: Obj::parse(to)?,
                new: new.0.into(),
                keep: keep.map(|id| id.0),
            },
            C::Link {
                object,
                parent,
                name,
            } => Self::Link {
                object: Obj::parse(object)?,
                parent: Obj::parse(parent)?,
                name: name.0.into(),
            },
            C::Remove {
                parent, name, keep, ..
            } => Self::Remove {
                parent: Obj::parse(parent)?,
                name: name.0.into(),
                keep: keep.map(|id| id.0),
            },
            C::Drop { id } => Self::Drop { id: id.0 },
        }))
    }

    /// The objects it names: the folders its names are in, and what it links.
    pub(crate) fn objects(&self) -> [Option<Obj>; 2] {
        match self {
            Self::Create { parent, .. } | Self::Remove { parent, .. } => [Some(*parent), None],
            Self::Rename { from, to, .. } => [Some(*from), Some(*to)],
            Self::Link { object, parent, .. } => [Some(*object), Some(*parent)],
            Self::Drop { .. } => [None, None],
        }
    }

    /// What `batch_end` sees of it. `resolve` answers the object an id of this
    /// owner is, where that is known.
    pub(crate) fn touch(&self, resolve: impl Fn(u64) -> Option<ObjectId>) -> Touch {
        let node = |object: &Obj| {
            NodeId(match *object {
                Obj::Held(object) => number(object),
                Obj::Made(id) => resolve(id).map_or_else(|| number(("made", id)), number),
            })
        };
        let name = |folder: &Obj, name: &[u8]| Name {
            folder: node(folder),
            name: number(name),
        };
        let hidden = |id: u64| Name {
            folder: HIDDEN,
            name: id,
        };
        let (mut names, mut objects) = (Vec::new(), Vec::new());
        match self {
            Self::Create {
                parent,
                name: leaf,
                id,
                ..
            } => {
                names.push(name(parent, leaf));
                objects.push(NodeId(number(("made", *id))));
            }
            Self::Rename {
                from,
                old,
                to,
                new,
                keep,
            } => {
                names.push(name(from, old));
                names.push(name(to, new));
                names.extend(keep.map(hidden));
            }
            Self::Link {
                object,
                parent,
                name: leaf,
            } => {
                names.push(name(parent, leaf));
                objects.push(node(object));
            }
            Self::Remove {
                parent,
                name: leaf,
                keep,
            } => {
                names.push(name(parent, leaf));
                names.extend(keep.map(hidden));
            }
            Self::Drop { id } => names.push(hidden(*id)),
        }
        Touch {
            class: Class::Names,
            names,
            objects,
        }
    }
}

/// The pages of NAMES as they come.
#[derive(Default)]
pub(crate) struct Names {
    entries: BTreeMap<u64, NameChange>,
    /// The bytes of the names in `entries`.
    bytes: u64,
    /// The ids of the log made so far.
    made: HashSet<u64>,
    /// The ids something was made in before they were.
    early: HashSet<u64>,
}

/// The most bytes of names of one owner: all a holder's cap of bytes lets it
/// have unsent ([`wire::NAME_WEIGHT`]).
pub(crate) const NAME_BYTES: u64 = CAP_BYTES / wire::NAME_WEIGHT;

impl Names {
    /// Take one page: `before` entries came in earlier ones, 0 starting over.
    /// Places rise, and all of them are at most a holder's cap, in number and
    /// in bytes of names. A folder is made before anything is made in it, so
    /// that the folders of a log are found in one round, in its order.
    pub(crate) fn page(&mut self, before: u32, page: &[wire::Named<'_>]) -> Result<()> {
        if before == 0 {
            *self = Self::default();
        }
        let held = self.entries.len();
        if usize::try_from(before) != Ok(held) || held + page.len() > wire::NAME_ENTRIES {
            return Err(INVAL);
        }
        for named in page {
            let rises = self
                .entries
                .last_key_value()
                .is_none_or(|(at, _)| *at < named.at.0);
            let change = NameChange::of(&named.change)?.ok_or(INVAL)?;
            self.bytes = self.bytes.saturating_add(named.change.name_bytes());
            if !rises || self.bytes > NAME_BYTES {
                return Err(INVAL);
            }
            if let NameChange::Create { parent, id, .. } = &change {
                if let Obj::Made(folder) = parent
                    && !self.made.contains(folder)
                {
                    self.early.insert(*folder);
                }
                if self.early.contains(id) {
                    return Err(INVAL);
                }
                self.made.insert(*id);
            }
            self.entries.insert(named.at.0, change);
        }
        Ok(())
    }

    pub(crate) fn into_entries(self) -> BTreeMap<u64, NameChange> {
        self.entries
    }
}

/// Where an object may be found.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Place<'a> {
    /// Under a name of the entries.
    Name { folder: Obj, name: &'a [u8] },
    /// The hidden name of this id.
    Kept(u64),
}

/// Which id of the log a name had before an entry that takes it away: what
/// must be found there. `None`: an object the log did not make.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Expect {
    pub from: Option<u64>,
    pub to: Option<u64>,
}

/// What the names say of the ids the log made.
#[derive(Default)]
pub(crate) struct History<'a> {
    /// Every place each id had, oldest first.
    pub places: HashMap<u64, Vec<Place<'a>>>,
    /// By place in the log.
    pub expects: HashMap<u64, Expect>,
    /// Ids with no name left and none kept.
    pub gone: HashSet<u64>,
}

/// Go through the entries with the handles of `resolved` standing for their
/// ids, so that a folder named both ways is one folder.
pub(crate) fn history<'a>(
    entries: &'a BTreeMap<u64, NameChange>,
    resolved: &HashMap<u64, ObjectId>,
) -> History<'a> {
    let mut walk = Walk {
        resolved,
        by_object: resolved.iter().map(|(id, o)| (*o, *id)).collect(),
        names: HashMap::new(),
        kept: HashMap::new(),
        history: History::default(),
    };
    for (at, change) in entries {
        walk.change(*at, change);
    }
    walk.end()
}

/// The names and hidden names the log's ids have, as far as it has been read.
struct Walk<'a, 'r> {
    resolved: &'r HashMap<u64, ObjectId>,
    by_object: HashMap<ObjectId, u64>,
    names: HashMap<(Obj, &'a [u8]), u64>,
    kept: HashMap<u64, u64>,
    history: History<'a>,
}

impl<'a> Walk<'a, '_> {
    fn normal(&self, object: Obj) -> Obj {
        match object {
            Obj::Made(id) => self
                .resolved
                .get(&id)
                .map_or(object, |found| Obj::Held(*found)),
            Obj::Held(_) => object,
        }
    }

    fn named(&mut self, folder: Obj, name: &'a [u8], id: u64) {
        self.names.insert((folder, name), id);
        self.history
            .places
            .entry(id)
            .or_default()
            .push(Place::Name { folder, name });
    }

    fn keep(&mut self, keep: u64, id: u64) {
        self.kept.insert(keep, id);
        self.history
            .places
            .entry(id)
            .or_default()
            .push(Place::Kept(keep));
    }

    fn change(&mut self, at: u64, change: &'a NameChange) {
        match change {
            NameChange::Create {
                parent, name, id, ..
            } => self.named(self.normal(*parent), name, *id),
            NameChange::Rename {
                from,
                old,
                to,
                new,
                keep,
            } => {
                let (from, to) = (self.normal(*from), self.normal(*to));
                let moved = self.names.remove(&(from, &**old));
                let over = self.names.remove(&(to, &**new));
                let expect = Expect {
                    from: moved,
                    to: over,
                };
                self.history.expects.insert(at, expect);
                if let (Some(over), Some(keep)) = (over, keep) {
                    self.keep(*keep, over);
                }
                if let Some(moved) = moved {
                    self.named(to, new, moved);
                }
            }
            NameChange::Link {
                object,
                parent,
                name,
            } => {
                let id = match self.normal(*object) {
                    Obj::Made(id) => Some(id),
                    Obj::Held(object) => self.by_object.get(&object).copied(),
                };
                if let Some(id) = id {
                    self.named(self.normal(*parent), name, id);
                }
            }
            NameChange::Remove { parent, name, keep } => {
                let removed = self.names.remove(&(self.normal(*parent), &**name));
                let expect = Expect {
                    from: removed,
                    to: None,
                };
                self.history.expects.insert(at, expect);
                if let (Some(id), Some(keep)) = (removed, keep) {
                    self.keep(*keep, id);
                }
            }
            NameChange::Drop { id } => {
                self.kept.remove(id);
            }
        }
    }

    fn end(self) -> History<'a> {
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

/// Find what the log made, at the places its ids had, newest first. A place in
/// a folder not found yet waits for that folder, so that each place is looked at
/// once at most, however the folders depend on one another: the work is linear
/// in the places.
pub(crate) fn find(
    places: &HashMap<u64, Vec<Place<'_>>>,
    resolved: &mut HashMap<u64, ObjectId>,
    mut look: impl FnMut(u64, &Place<'_>, &HashMap<u64, ObjectId>) -> Result<Option<ObjectId>>,
) -> Result<()> {
    let mut queue: VecDeque<(u64, &Place<'_>)> = places
        .iter()
        .flat_map(|(id, places)| places.iter().rev().map(move |place| (*id, place)))
        .collect();
    let mut waiting: HashMap<u64, Vec<(u64, &Place<'_>)>> = HashMap::new();
    while let Some((id, place)) = queue.pop_front() {
        if resolved.contains_key(&id) {
            continue;
        }
        if let Place::Name {
            folder: Obj::Made(folder),
            ..
        } = place
            && !resolved.contains_key(folder)
        {
            waiting.entry(*folder).or_default().push((id, place));
            continue;
        }
        if let Some(object) = look(id, place, resolved)? {
            resolved.insert(id, object);
            queue.extend(waiting.remove(&id).unwrap_or_default());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use glidenfs_wire::codec::Bytes;

    fn made<'a>(at: u64, parent: u64, id: u64, new: wire::New<'a>) -> wire::Named<'a> {
        wire::Named {
            at: wire::Seq(at),
            change: wire::Change::Create {
                parent: wire::Object::Created {
                    id: wire::Made(parent),
                },
                name: Bytes(b"n"),
                id: wire::Made(id),
                new,
                mode: 0o644,
                uid: 0,
                gid: 0,
            },
        }
    }

    #[test]
    fn a_folder_made_after_what_is_in_it_is_refused() {
        // Folder 9 was made before this log began.
        let in_order = [
            made(1, 9, 1, wire::New::Folder {}),
            made(2, 1, 2, wire::New::File {}),
        ];
        assert!(Names::default().page(0, &in_order).is_ok());
        let child_first = [
            made(1, 2, 1, wire::New::File {}),
            made(2, 9, 2, wire::New::Folder {}),
        ];
        assert!(Names::default().page(0, &child_first).is_err());
    }

    #[test]
    fn names_past_the_byte_limit_are_refused() {
        let target = vec![b'x'; 4095];
        let symlink = wire::New::Symlink {
            target: Bytes(&target),
        };
        // 4 KiB of names each.
        let most = NAME_BYTES / 4096;
        let page: Vec<_> = (1..=most + 1).map(|at| made(at, 0, at, symlink)).collect();
        let under = page.get(..page.len() - 1).unwrap_or_default();
        assert!(Names::default().page(0, under).is_ok());
        assert!(Names::default().page(0, &page).is_err());
    }

    /// Audit 11 L11-3, a unit test so that looks can be counted: a chain of
    /// folders each made in the one before, and creates under names that are
    /// not there in the last of them, take one look each.
    #[test]
    fn a_large_send_is_looked_up_once_a_place() -> Result<()> {
        const CHAIN: u64 = 2_000;
        const DECOYS: u64 = 2_000;
        let lent = Obj::Held(ObjectId::new(&[1; 8]).ok_or(INVAL)?);
        let folder = |id: u64| {
            let parent = match id {
                1 => lent,
                _ => Obj::Made(id - 1),
            };
            vec![Place::Name {
                folder: parent,
                name: b"n",
            }]
        };
        let mut places: HashMap<u64, Vec<Place<'_>>> =
            (1..=CHAIN).map(|id| (id, folder(id))).collect();
        for id in CHAIN + 1..=CHAIN + DECOYS {
            places.insert(
                id,
                vec![Place::Name {
                    folder: Obj::Made(CHAIN),
                    name: b"decoy",
                }],
            );
        }
        let found = ObjectId::new(&[2; 8]).ok_or(INVAL)?;
        let mut resolved = HashMap::new();
        let mut looks = 0;
        find(&places, &mut resolved, |id, _, _| {
            looks += 1;
            Ok((id <= CHAIN).then_some(found))
        })?;
        assert_eq!(u64::try_from(resolved.len()).ok(), Some(CHAIN));
        assert_eq!(looks, CHAIN + DECOYS);
        Ok(())
    }
}
