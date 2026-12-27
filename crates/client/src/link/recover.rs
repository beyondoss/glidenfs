//! What a holder does between HELLO and the first APPLY of a connection. The
//! server keeps nothing of it: the holder asks where the objects its log made
//! are (FIND), and for a server that read its log from disk it decides what
//! each change sent again needs ([`Redoing`], by `ownership::redo`).
use super::history::{History, Kind, Obj, Spot, history};
use crate::{owner::Owner, ring::Entry, tree::Handle};
use glidenfs_kernels::ownership::{
    NodeId, Position,
    holder::log_end,
    redo::{self, Class, Replay},
};
use glidenfs_wire::{
    codec::Bytes,
    owner::{self as wire, Change, Expected, Made, Object, Place, Sought},
};
use std::{
    collections::{HashMap, HashSet},
    io,
};

/// The most bytes one page of FIND is, well under a record's.
const PAGE: usize = 512 << 10;
/// What an item and a place cost beside their names, generously.
const ITEM: usize = 96;
const PLACE: usize = 48;

/// A place of an item of a page.
pub(super) enum At {
    In(Handle, Vec<u8>),
    Under(u32, Vec<u8>),
    Kept(u64),
}

/// One item of a page, owned so that it outlives what it was read from.
pub(super) struct Item {
    id: u64,
    kind: Kind,
    places: Vec<At>,
    handle: Option<Handle>,
}

impl Item {
    pub(super) fn sought(&self) -> io::Result<Sought<'_>> {
        let places = self.places.iter().map(|place| match place {
            At::In(folder, name) => Place::In {
                folder: Bytes(&folder.0),
                name: Bytes(name),
            },
            At::Under(item, name) => Place::Under {
                item: *item,
                name: Bytes(name),
            },
            At::Kept(keep) => Place::Kept { keep: Made(*keep) },
        });
        let handles = self.handle.iter().map(|h| Bytes(&h.0));
        Ok(Sought {
            id: Made(self.id),
            new: self.kind.wire(),
            places: list(places.collect())?,
            handles: list(handles.collect())?,
        })
    }
}

fn list<T, const MAX: usize>(values: Vec<T>) -> io::Result<wire::List<T, MAX>> {
    let too_long = || io::Error::new(io::ErrorKind::InvalidData, "a list too long");
    wire::List::new(values).ok_or_else(too_long)
}

/// What a repeat decides from the whole log, once every handle that can be
/// found is.
pub(super) struct Redoing {
    replay: Replay,
    /// By place in the log: the ids a name had before an entry takes it.
    expects: HashMap<u64, super::history::Expect>,
    gone: HashSet<u64>,
    kinds: HashMap<u64, Kind>,
    /// Ids made at or before the mark, removed since, that FIND did not find:
    /// the server holds no such id and nothing of them is left to do.
    lost: HashSet<u64>,
}

impl Redoing {
    /// What the server is to do with `change`, sent at `seq`.
    pub(super) fn redo(&self, seq: Position, change: &Change<'_>) -> wire::Redo<'_> {
        let class = match change {
            Change::Write { .. } | Change::Setattr { .. } | Change::Skipped {} => Class::Data,
            _ => Class::Names,
        };
        match redo::step(self.replay, class, seq).1 {
            redo::Redo::Run => wire::Redo::Run {},
            redo::Redo::Skip => wire::Redo::Skip {},
            // It ran before the object went; a look would be refused STALE.
            redo::Redo::Check if self.names_lost(change) => wire::Redo::Skip {},
            redo::Redo::Check => {
                let expect = self.expects.get(&seq.0).copied().unwrap_or_default();
                wire::Redo::Check {
                    from: expect.from.and_then(|id| self.expected(id)),
                    to: expect.to.and_then(|id| self.expected(id)),
                }
            }
            redo::Redo::RunIfThere => wire::Redo::IfThere {
                gone: match change {
                    Change::Write { file, .. } => self.removed(file),
                    Change::Setattr { object, .. } => self.removed(object),
                    _ => false,
                },
            },
        }
    }

    fn names_lost(&self, change: &Change<'_>) -> bool {
        let lost = |object: &Object<'_>| match object {
            Object::Created { id } => self.lost.contains(&id.0),
            Object::Held { .. } => false,
        };
        match change {
            Change::Rename { from, to, .. } => lost(from) || lost(to),
            Change::Link { object, parent, .. } => lost(object) || lost(parent),
            Change::Create { parent, .. } | Change::Remove { parent, .. } => lost(parent),
            Change::Write { .. }
            | Change::Setattr { .. }
            | Change::Drop { .. }
            | Change::Skipped {} => false,
        }
    }

    fn expected(&self, id: u64) -> Option<Expected<'_>> {
        let new = self.kinds.get(&id)?.wire();
        Some(Expected { id: Made(id), new })
    }

    /// Whether what is named may be gone by a later change: nothing else
    /// reaches a lent folder, so what a handle names is.
    fn removed(&self, object: &Object<'_>) -> bool {
        match object {
            Object::Held { .. } => true,
            Object::Created { id } => self.gone.contains(&id.0),
        }
    }
}

/// What [`Recovering::step`] says to do next.
pub(super) enum Step {
    /// A page is out.
    Wait,
    /// Send this page.
    Ask(Vec<Item>),
    /// Nothing more can be found: send the log, a repeat with this.
    Done(Option<Redoing>),
}

pub(super) struct Recovering {
    /// The name changes of the log, as they were when HELLO was answered.
    entries: Vec<Entry>,
    /// Where the saved mark stands, for a server that read the log from disk.
    mark: Option<Position>,
    /// The creates whose handle is asked for, in the log's order.
    wanted: Vec<NodeId>,
    /// Where the next page starts in `wanted`.
    next: usize,
    /// Where each item of the page out is in `wanted`.
    page: Vec<usize>,
    found: HashMap<u64, Handle>,
    /// This pass over `wanted` found something, and left places out for a
    /// folder not found yet.
    progress: bool,
    blocked: bool,
}

impl Recovering {
    pub(super) fn new(owner: &Owner, mark: Option<wire::Seq>) -> io::Result<Self> {
        let end = owner.holder(log_end);
        let first = owner.first().unwrap_or(Position(end.0 + 1));
        let mut entries = Vec::new();
        for at in first.0..=end.0 {
            let Some(entry) = owner.entry(Position(at))? else {
                let why = "an entry of the log is not in the ring";
                return Err(io::Error::new(io::ErrorKind::InvalidData, why));
            };
            if names(&entry.change()?.1) {
                entries.push(entry);
            }
        }
        let wanted = owner.state().unfound();
        Ok(Self {
            entries,
            mark: mark.map(|seq| Position(seq.0)),
            wanted,
            next: 0,
            page: Vec::new(),
            found: HashMap::new(),
            progress: false,
            blocked: false,
        })
    }

    /// What the log says, with every handle there is standing for its id.
    fn history<'e>(
        entries: &'e [Entry],
        found: &HashMap<u64, Handle>,
        owner: &Owner,
    ) -> io::Result<History<'e>> {
        let mut resolved = found.clone();
        let state = owner.state();
        for entry in entries {
            let (_, change) = entry.change()?;
            let made = match change {
                Change::Create { id, .. } => Some(id),
                _ => None,
            };
            let objects = match change {
                Change::Rename { from, to, .. } => [Some(from), Some(to)],
                Change::Link { object, parent, .. } => [Some(object), Some(parent)],
                Change::Remove { parent, .. } | Change::Create { parent, .. } => {
                    [Some(parent), None]
                }
                _ => [None, None],
            };
            let ids = objects.into_iter().flatten().filter_map(|o| match o {
                Object::Created { id } => Some(id),
                Object::Held { .. } => None,
            });
            for id in ids.chain(made) {
                if let Some(handle) = state.named(NodeId(id.0)) {
                    resolved.entry(id.0).or_insert(handle);
                }
            }
        }
        drop(state);
        history(entries, &resolved)
    }

    pub(super) fn step(&mut self, owner: &Owner) -> io::Result<Step> {
        if !self.page.is_empty() {
            return Ok(Step::Wait);
        }
        loop {
            if self.next < self.wanted.len() {
                let items = self.next_page(owner)?;
                if !items.is_empty() {
                    return Ok(Step::Ask(items));
                }
            }
            // A pass that found folders may now reach into them.
            if self.progress && self.blocked {
                (self.next, self.progress, self.blocked) = (0, false, false);
                continue;
            }
            return self.done(owner).map(Step::Done);
        }
    }

    fn next_page(&mut self, owner: &Owner) -> io::Result<Vec<Item>> {
        let history = Self::history(&self.entries, &self.found, owner)?;
        let mut items: Vec<Item> = Vec::new();
        let mut within: HashMap<u64, u32> = HashMap::new();
        let mut bytes = 0;
        while let Some(&node) = self.wanted.get(self.next) {
            if items.len() == wire::FINDS || bytes >= PAGE {
                break;
            }
            let at = self.next;
            self.next += 1;
            let (Some(kind), false) =
                (history.kinds.get(&node.0), self.found.contains_key(&node.0))
            else {
                continue;
            };
            let mut size = ITEM;
            let mut places = Vec::new();
            let spots = history.places.get(&node.0).map(Vec::as_slice);
            for spot in spots.unwrap_or_default().iter().rev() {
                let (place, long) = match *spot {
                    Spot::Kept(keep) => (At::Kept(keep), 0),
                    Spot::Name { folder, name } => match folder {
                        Obj::Held(folder) => (At::In(folder, name.to_vec()), name.len()),
                        Obj::Made(folder) => match within.get(&folder) {
                            Some(item) => (At::Under(*item, name.to_vec()), name.len()),
                            None => {
                                self.blocked = true;
                                continue;
                            }
                        },
                    },
                };
                // The newest matter most; one item always goes.
                if places.len() == wire::PLACES || (size + PLACE + long > PAGE) {
                    break;
                }
                size += PLACE + long;
                places.push(place);
            }
            let handle = owner.state().tree.handle(node);
            if places.is_empty() && handle.is_none() {
                continue;
            }
            if !items.is_empty() && bytes + size > PAGE {
                self.next = at;
                break;
            }
            bytes += size;
            let item = u32::try_from(items.len()).map_err(io::Error::other)?;
            within.insert(node.0, item);
            self.page.push(at);
            items.push(Item {
                id: node.0,
                kind: kind.clone(),
                places,
                handle,
            });
        }
        Ok(items)
    }

    /// The answer to the page out: what it found.
    pub(super) fn found(&mut self, handles: &[Option<Handle>]) -> io::Result<Vec<(Made, Handle)>> {
        if handles.len() != self.page.len() {
            let why = "FIND answered another number of items";
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        }
        let mut made = Vec::new();
        for (at, handle) in self.page.drain(..).zip(handles) {
            if let (Some(node), Some(handle)) = (self.wanted.get(at), handle) {
                self.found.insert(node.0, *handle);
                self.progress = true;
                made.push((Made(node.0), *handle));
            }
        }
        Ok(made)
    }

    /// The page out was not taken: it is asked again.
    pub(super) fn not_taken(&mut self) {
        if let Some(first) = self.page.first() {
            self.next = *first;
        }
        self.page.clear();
    }

    fn done(&self, owner: &Owner) -> io::Result<Option<Redoing>> {
        let Some(mark) = self.mark else {
            return Ok(None);
        };
        let history = Self::history(&self.entries, &self.found, owner)?;
        let after = history.touches.into_iter().filter(|(at, _)| *at > mark.0);
        let (places, touches): (Vec<_>, Vec<_>) =
            after.map(|(at, touch)| (Position(at), touch)).unzip();
        let lost = history.gone.iter().copied().filter(|id| {
            let born = history.born.get(id);
            born.is_some_and(|at| *at <= mark.0) && !self.found.contains_key(id)
        });
        let lost = lost.collect();
        Ok(Some(Redoing {
            lost,
            replay: redo::repeat(mark, &places, &touches),
            expects: history.expects,
            gone: history.gone,
            kinds: history.kinds,
        }))
    }
}

fn names(change: &Change<'_>) -> bool {
    !matches!(
        change,
        Change::Write { .. } | Change::Setattr { .. } | Change::Skipped {}
    )
}
