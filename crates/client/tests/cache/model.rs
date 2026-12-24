//! What the server knows: files in memory, and whole-file and byte-range locks.
use glidenfs_client::{
    cache::{self, Told},
    fuse::{
        Lock, Waiting,
        reply::{self, Attr},
    },
};
use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    time::Duration,
};

pub(super) const SHARED_LOCK: u32 = 0;
pub(super) const UNLOCK: u32 = 2;
/// The lease left on what `a` owns: more than the second it may be trusted.
pub(super) const LEASE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Node {
    pub(super) names: Option<BTreeMap<Vec<u8>, u64>>,
    pub(super) data: Vec<u8>,
    pub(super) mode: u32,
    pub(super) change: u64,
    /// The change each mount made last.
    pub(super) changed_by: [u64; 2],
    pub(super) mtime: (u64, u32),
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Held {
    pub(super) mount: usize,
    pub(super) node: u64,
    pub(super) owner: u64,
    pub(super) flock: bool,
    pub(super) lock: Lock,
}

/// How the client keeps a kernel with the writeback cache right, if it asks
/// for that cache at all (`GNFS_RULE`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Rule {
    /// No writeback cache.
    #[default]
    Off,
    /// The writeback cache and nothing else.
    Writeback,
    /// A file changed elsewhere gets a new node id at the next lookup.
    Ids,
    /// A new node id only for a file nobody has open; a file that is open is
    /// forgotten and its length pushed with `FUSE_NOTIFY_STORE`.
    Push,
}

impl Rule {
    pub fn asked() -> Self {
        match std::env::var("GNFS_RULE").as_deref() {
            Ok("wb") => Self::Writeback,
            Ok("ids") => Self::Ids,
            Ok("push") => Self::Push,
            _ => Self::Off,
        }
    }
}

/// What one kernel has under one node id.
pub(super) struct Wire {
    /// The other sandbox's last change the kernel has been told of.
    pub(super) seen: u64,
    pub(super) opens: u32,
}

/// Node ids above this are a file's later inodes.
const ALIAS: u64 = 1 << 32;

pub(super) fn file_of(wire: u64) -> u64 {
    wire % ALIAS
}

#[derive(Default)]
pub(super) struct State {
    pub(super) nodes: HashMap<u64, Node>,
    pub(super) next: u64,
    pub(super) clock: u64,
    /// The server's mtime does not move: two writes within one of its ticks.
    pub(super) coarse: bool,
    /// What mount `a` owns.
    pub(super) owned: HashSet<u64>,
    pub(super) told: [HashMap<u64, Told>; 2],
    pub(super) locks: Vec<Held>,
    pub(super) waiting: Vec<(Held, Waiting)>,
    /// A restore that mount `a` has not noticed.
    pub(super) restored: bool,
    /// The sandbox lost its right to write: pages it writes back are refused.
    pub(super) lost: bool,
    /// Requests of mount `a` that read data, and that asked for attributes.
    pub(super) reads: u64,
    pub(super) looks: u64,
    /// Requests of mount `a`, by opcode.
    pub(super) asked: BTreeMap<u32, u64>,
    pub(super) rule: Rule,
    /// Each node id a kernel has for a file, and the id a lookup answers.
    pub(super) wires: HashMap<(usize, u64), Wire>,
    /// The ids of each file, so that forgetting one does not walk them all.
    pub(super) ids: HashMap<(usize, u64), Vec<u64>>,
    pub(super) current: HashMap<(usize, u64), u64>,
    pub(super) renewed: u64,
    /// Files opened with `FOPEN_DIRECT_IO`.
    pub(super) direct: HashSet<u64>,
}

impl State {
    fn other_changed(&self, mount: usize, node: u64) -> u64 {
        self.nodes.get(&node).map_or(0, |n| n.changed_by[1 - mount])
    }

    /// Whether the kernel behind `wire` has not been told of the other
    /// sandbox's last change.
    pub(super) fn stale(&self, mount: usize, wire: u64) -> bool {
        let seen = self.wires.get(&(mount, wire)).map(|w| w.seen);
        seen.is_some_and(|seen| self.other_changed(mount, file_of(wire)) > seen)
    }

    /// The node id a lookup of `file` answers with.
    pub(super) fn wire(&mut self, mount: usize, file: u64) -> u64 {
        let changed = self.other_changed(mount, file);
        let regular = self.nodes.get(&file).is_some_and(|n| n.names.is_none());
        let mut wire = self.current.get(&(mount, file)).copied().unwrap_or(file);
        let open = self.wires.get(&(mount, wire)).is_some_and(|w| w.opens > 0);
        let renew = regular
            && self.stale(mount, wire)
            && match self.rule {
                Rule::Ids => true,
                Rule::Push => !open,
                Rule::Off | Rule::Writeback => false,
            };
        if renew {
            self.renewed += 1;
            wire = file | (self.renewed * ALIAS);
        }
        self.current.insert((mount, file), wire);
        if let Entry::Vacant(new) = self.wires.entry((mount, wire)) {
            new.insert(Wire {
                seen: changed,
                opens: 0,
            });
            self.ids.entry((mount, file)).or_default().push(wire);
        }
        wire
    }

    /// The node ids of `file` this kernel may hold, each now told of every
    /// change, with whether it had not been.
    pub(super) fn tell(&mut self, mount: usize, file: u64) -> Vec<(u64, bool)> {
        let changed = self.other_changed(mount, file);
        let ids = self.ids.get(&(mount, file)).cloned().unwrap_or_default();
        let mut wires: Vec<_> = ids
            .into_iter()
            .filter_map(|wire| {
                let w = self.wires.get_mut(&(mount, wire))?;
                let stale = changed > w.seen;
                w.seen = changed;
                Some((wire, stale))
            })
            .collect();
        if wires.is_empty() {
            wires.push((file, false));
        }
        wires
    }

    pub(super) fn touch(&mut self, mount: usize, node: u64) {
        self.clock += 1;
        let (clock, coarse) = (self.clock, self.coarse);
        if let Some(n) = self.nodes.get_mut(&node) {
            n.change = clock;
            n.changed_by[mount] = clock;
            if !coarse {
                n.mtime = (clock, 0);
            }
        }
    }

    pub(super) fn attr(&mut self, mount: usize, node: u64) -> Option<Attr> {
        let n = self.nodes.get(&node)?;
        let now = Told {
            change: n.change,
            size: n.data.len() as u64,
            mtime: n.mtime,
        };
        let kind = if n.names.is_some() {
            0o040_000
        } else {
            0o100_000
        };
        let mode = kind | n.mode;
        let told = cache::shown(self.told[mount].get(&node).copied(), now);
        self.told[mount].insert(node, told);
        Some(Attr {
            ino: node,
            size: told.size,
            blocks: told.size.div_ceil(512),
            times: [told.mtime; 3],
            mode,
            nlink: 1,
            ..Attr::default()
        })
    }

    pub(super) fn valid(&self, mount: usize, node: u64) -> Duration {
        cache::valid((mount == 0 && self.owned.contains(&node)).then_some(LEASE))
    }

    pub(super) fn entry(&mut self, mount: usize, node: u64) -> Option<[u8; 128]> {
        let valid = self.valid(mount, node);
        let attr = self.attr(mount, node)?;
        let wire = self.wire(mount, node);
        Some(reply::entry(wire, 0, valid, &attr))
    }

    pub(super) fn child(&self, parent: u64, name: &[u8]) -> Option<u64> {
        self.nodes.get(&parent)?.names.as_ref()?.get(name).copied()
    }

    pub(super) fn make(
        &mut self,
        mount: usize,
        parent: u64,
        name: &[u8],
        mode: u32,
        folder: bool,
    ) -> Option<u64> {
        if self.child(parent, name).is_some() {
            return None;
        }
        self.next += 1;
        let node = self.next;
        let new = Node {
            names: folder.then(BTreeMap::new),
            mode: mode & 0o7777,
            ..Node::default()
        };
        self.nodes.insert(node, new);
        self.nodes
            .get_mut(&parent)?
            .names
            .as_mut()?
            .insert(name.to_vec(), node);
        self.touch(mount, node);
        self.touch(mount, parent);
        Some(node)
    }

    pub(super) fn conflict(&self, want: Held) -> Option<Held> {
        self.locks.iter().copied().find(|h| {
            h.node == want.node
                && h.flock == want.flock
                && (h.mount, h.owner) != (want.mount, want.owner)
                && h.lock.start <= want.lock.end
                && want.lock.start <= h.lock.end
                && (h.lock.kind != SHARED_LOCK || want.lock.kind != SHARED_LOCK)
        })
    }

    /// Drop `owner`'s locks in the range, keeping what lies outside it.
    pub(super) fn release(&mut self, gone: Held) {
        let mut kept = Vec::new();
        for held in self.locks.drain(..) {
            let same = (held.mount, held.node, held.owner, held.flock)
                == (gone.mount, gone.node, gone.owner, gone.flock);
            if !same || held.lock.end < gone.lock.start || gone.lock.end < held.lock.start {
                kept.push(held);
                continue;
            }
            if held.lock.start < gone.lock.start {
                let lock = Lock {
                    end: gone.lock.start - 1,
                    ..held.lock
                };
                kept.push(Held { lock, ..held });
            }
            if gone.lock.end < held.lock.end {
                let lock = Lock {
                    start: gone.lock.end + 1,
                    ..held.lock
                };
                kept.push(Held { lock, ..held });
            }
        }
        self.locks = kept;
    }

    pub(super) fn take(&mut self, want: Held) {
        self.release(want);
        self.locks.push(want);
    }
}

pub(super) fn whole(mount: usize, node: u64, owner: u64, flock: bool) -> Held {
    let lock = Lock {
        start: 0,
        end: u64::MAX,
        kind: UNLOCK,
        pid: 0,
    };
    Held {
        mount,
        node,
        owner,
        flock,
        lock,
    }
}
