//! What the server knows: files in memory, and whole-file and byte-range locks.
use glidenfs_client::{
    cache::{self, Told},
    fuse::{
        Lock, LockKind, Waiting,
        reply::{self, Stat},
    },
    privileges::{self, SetId},
};
use glidenfs_wire::attr::Time;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::Duration,
};

/// The lease left on what `a` owns: more than the second it may be trusted.
pub(super) const LEASE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Node {
    pub(super) names: Option<BTreeMap<Vec<u8>, u64>>,
    pub(super) data: Vec<u8>,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) capability: Option<Vec<u8>>,
    pub(super) change: u64,
    pub(super) mtime: Time,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Held {
    pub(super) mount: usize,
    pub(super) node: u64,
    pub(super) owner: u64,
    pub(super) flock: bool,
    pub(super) lock: Lock,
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
    /// Files opened with `FOPEN_DIRECT_IO`.
    pub(super) direct: HashSet<u64>,
    /// Each direct write whose pages were dropped before it was made.
    pub(super) flushed: HashSet<(usize, u64)>,
    /// Files whose next READ is answered late.
    pub(super) slow: HashSet<u64>,
    /// Files whose every READ for mount `a` takes a moment.
    pub(super) lagging: HashSet<u64>,
}

impl State {
    pub(super) fn touch(&mut self, node: u64) {
        self.clock += 1;
        let (clock, coarse) = (self.clock, self.coarse);
        if let Some(n) = self.nodes.get_mut(&node) {
            n.change = clock;
            if !coarse {
                n.mtime = Time {
                    seconds: clock,
                    nanos: 0,
                };
            }
        }
    }

    /// A write, truncation or change of owner: what it takes from the file.
    pub(super) fn changed_privileges(&mut self, node: u64, set_id: SetId) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.mode = privileges::after_change(n.mode, set_id);
            n.capability = None;
        }
    }

    pub(super) fn attr(&mut self, mount: usize, node: u64) -> Option<Stat> {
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
        Some(Stat {
            ino: node,
            size: told.size,
            blocks: told.size.div_ceil(512),
            times: [told.mtime; 3],
            mode,
            nlink: 1,
            uid: n.uid,
            gid: n.gid,
            ..Stat::default()
        })
    }

    pub(super) fn valid(&self, mount: usize, node: u64) -> Duration {
        cache::valid((mount == 0 && self.owned.contains(&node)).then_some(LEASE))
    }

    pub(super) fn entry(&mut self, mount: usize, node: u64) -> Option<[u8; 128]> {
        let valid = self.valid(mount, node);
        let attr = self.attr(mount, node)?;
        Some(reply::entry(node, 0, valid, &attr))
    }

    pub(super) fn child(&self, parent: u64, name: &[u8]) -> Option<u64> {
        self.nodes.get(&parent)?.names.as_ref()?.get(name).copied()
    }

    pub(super) fn make(
        &mut self,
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
        self.touch(node);
        self.touch(parent);
        Some(node)
    }

    pub(super) fn conflict(&self, want: Held) -> Option<Held> {
        self.locks.iter().copied().find(|h| {
            h.node == want.node
                && h.flock == want.flock
                && (h.mount, h.owner) != (want.mount, want.owner)
                && h.lock.start <= want.lock.end
                && want.lock.start <= h.lock.end
                && (h.lock.kind != LockKind::Read || want.lock.kind != LockKind::Read)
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
        kind: LockKind::Unlock,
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
