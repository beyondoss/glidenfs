//! The filesystem under the state, with the recovery records beside it: what
//! is visible, what would survive a crash, and which descriptor would hear of
//! a failed writeback.

use crate::ObjectKind;
use crate::plan::Work;
use glidenfs_kernels::grace::Kind;
use glidenfs_kernels::io_check::File;
use std::{collections::BTreeMap, vec, vec::Vec};

use super::wire::M;

pub const ROOT: u8 = 0;
/// `d0`, `d1`.
pub const D0: u8 = 1;
pub const D1: u8 = 2;
/// `d0/a`.
pub const F0: u8 = 3;
/// `d1/b`.
pub const F1: u8 = 4;
/// A private name is this plus the object's number.
pub const STAGED: u8 = 100;
/// The users of a scenario with real owners (`owners`).
pub const USERS: usize = 3;

pub type Names = BTreeMap<(u8, u8), u8>;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Inode {
    pub kind: ObjectKind,
    /// The version of its bytes; 0 is empty.
    pub live: u8,
    pub durable: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Fd {
    pub inode: u8,
    /// When it was opened, against `Disk::clock`.
    opened: u8,
    /// With real owners, what the kernel last said yes to, by user and for
    /// reading and writing: the file as it was observed then.
    pub approved: [[Option<File>; 2]; USERS],
}

/// A write whose writeback fails.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Lost {
    inode: u8,
    at: u8,
    /// Its pages are gone.
    dropped: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Disk {
    pub live: Names,
    pub durable: Names,
    pub inodes: BTreeMap<u8, Inode>,
    /// Owner, group and mode of the files a scenario with real owners has. A
    /// file not here is everyone's.
    pub attrs: BTreeMap<u8, File>,
    pub fds: BTreeMap<u8, Fd>,
    failing: Vec<Lost>,
    clock: u8,
    version: u8,
    next: u8,
    /// Clients recorded as confirmed.
    pub confirmed: u32,
    /// The recovery record of each client.
    pub records: [Option<Kind>; 4],
    /// Clients whose loss of state reached the disk.
    pub lost: u32,
    /// Clients whose own reboot replaced them.
    pub replaced: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fate {
    Ok,
    Err,
    /// The change was made, and a later step that is not a flush failed.
    Late,
    FlushFailed,
    /// A write that succeeds and whose writeback will fail.
    Lost,
    /// A write of no bytes (§18.32.3).
    Empty,
    /// A create that makes the file under its name, and succeeds.
    InPlace,
    /// A create in place that finds its name there.
    Taken,
}

impl Disk {
    /// d0/a is file `F0` and d1/b is file `F1`, both durable.
    pub fn new(records: &[(u8, Kind)]) -> Self {
        let dir = Inode {
            kind: ObjectKind::Directory,
            live: 1,
            durable: 1,
        };
        let file = Inode {
            kind: ObjectKind::File,
            ..dir
        };
        let names = Names::from([
            ((ROOT, 0), D0),
            ((ROOT, 1), D1),
            ((D0, 0), F0),
            ((D1, 1), F1),
        ]);
        let mut kept = [None; 4];
        for (client, kind) in records {
            kept[usize::from(*client)] = Some(*kind);
        }
        Self {
            live: names.clone(),
            durable: names,
            inodes: BTreeMap::from([(ROOT, dir), (D0, dir), (D1, dir), (F0, file), (F1, file)]),
            attrs: BTreeMap::new(),
            fds: BTreeMap::new(),
            failing: Vec::new(),
            clock: 0,
            version: 1,
            next: 5,
            confirmed: 0,
            records: kept,
            lost: 0,
            replaced: 0,
        }
    }

    fn tick(&mut self) -> u8 {
        self.clock += 1;
        self.clock
    }

    pub fn open(&mut self, inode: u8) -> u8 {
        // Numbered within its object, so that the order in which descriptors
        // of different objects were opened makes no new world.
        let fd = (inode * 16 + 1..=u8::MAX)
            .find(|f| !self.fds.contains_key(f))
            .unwrap();
        let opened = self.tick();
        let approved = Default::default();
        self.fds.insert(
            fd,
            Fd {
                inode,
                opened,
                approved,
            },
        );
        fd
    }

    pub fn inode_of(&self, fd: u8) -> u8 {
        self.fds[&fd].inode
    }

    pub fn get(&self, dir: u8, name: u8) -> Option<u8> {
        self.live.get(&(dir, name)).copied()
    }

    /// A new inode. It is durable once a flushed name shows it: the journal
    /// commits both.
    pub fn create(&mut self, kind: ObjectKind) -> u8 {
        let inode = self.next;
        self.next += 1;
        let data = Inode {
            kind,
            live: 0,
            durable: 0,
        };
        self.inodes.insert(inode, data);
        inode
    }

    pub fn set(&mut self, dir: u8, name: u8, to: Option<u8>, durable: bool) {
        let tables: &mut [&mut Names] = if durable {
            &mut [&mut self.live, &mut self.durable]
        } else {
            &mut [&mut self.live]
        };
        for table in tables {
            match to {
                Some(inode) => table.insert((dir, name), inode),
                None => table.remove(&(dir, name)),
            };
        }
    }

    /// The host removes every name of `inode`.
    pub fn unlink_all(&mut self, inode: u8) {
        self.live.retain(|_, i| *i != inode);
        self.durable.retain(|_, i| *i != inode);
    }

    pub fn links(&self, inode: u8) -> usize {
        self.live.values().filter(|i| **i == inode).count()
    }

    pub fn truncate(&mut self, inode: u8, durable: bool) {
        let data = self.inodes.get_mut(&inode).unwrap();
        data.live = 0;
        if durable {
            data.durable = 0;
        }
        self.failing.retain(|l| l.inode != inode);
    }

    /// Returns the version written.
    pub fn write(&mut self, inode: u8, will_fail: bool) -> u8 {
        self.version += 1;
        let at = self.tick();
        self.inodes.get_mut(&inode).unwrap().live = self.version;
        if will_fail {
            self.failing.push(Lost {
                inode,
                at,
                dropped: false,
            });
        }
        self.version
    }

    /// `fsync` of `fd`. `false` when it reports a failed writeback. As Linux
    /// does, each description hears once of a failure after it was opened, and
    /// one opened later does not hear of it, though the pages are gone.
    pub fn sync(&mut self, fd: u8, fail: bool) -> bool {
        let now = self.tick();
        let Fd { inode, opened, .. } = self.fds[&fd];
        let heard = self
            .failing
            .iter()
            .any(|l| l.inode == inode && l.at > opened);
        let data = self.inodes.get_mut(&inode).unwrap();
        let mut drop_pages = fail;
        for lost in self.failing.iter_mut().filter(|l| l.inode == inode) {
            drop_pages |= !std::mem::replace(&mut lost.dropped, true);
        }
        self.fds.get_mut(&fd).unwrap().opened = now;
        if drop_pages {
            // The dirty pages are dropped, and later flushes succeed.
            data.live = data.durable;
        } else {
            data.durable = data.live;
        }
        !(fail || heard)
    }

    /// Restart, with the page cache either written out or gone. Startup
    /// removes the private names.
    pub fn crash(&mut self, cache_survived: bool) {
        if cache_survived {
            self.durable = self.live.clone();
            for data in self.inodes.values_mut() {
                data.durable = data.live;
            }
        }
        self.durable.retain(|(_, name), _| *name < STAGED);
        self.live = self.durable.clone();
        for data in self.inodes.values_mut() {
            data.live = data.durable;
        }
        self.fds.clear();
        self.failing.clear();
    }

    /// Only the order of opens and failing writes means anything: keep the
    /// times small, so that two worlds that behave alike are one.
    pub fn normalize(&mut self) {
        if self.failing.is_empty() {
            self.clock = 0;
            self.fds.values_mut().for_each(|f| f.opened = 0);
            return;
        }
        let mut times: Vec<u8> = self
            .fds
            .values()
            .map(|f| f.opened)
            .chain(self.failing.iter().map(|l| l.at))
            .collect();
        times.sort_unstable();
        times.dedup();
        let rank = |t: u8| times.binary_search(&t).unwrap_or_default() as u8 + 1;
        self.fds
            .values_mut()
            .for_each(|f| f.opened = rank(f.opened));
        self.failing.iter_mut().for_each(|l| l.at = rank(l.at));
        self.clock = times.len() as u8;
    }

    /// What a client could read of an object.
    pub fn content(&self, inode: u8) -> (u8, Vec<(u8, u8)>) {
        let listing = self
            .live
            .iter()
            .filter(|((dir, name), _)| *dir == inode && *name < STAGED)
            .map(|((_, name), i)| (*name, *i))
            .collect();
        (self.inodes[&inode].live, listing)
    }

    pub fn fates(work: &Work<M>, errors: u8) -> Vec<Fate> {
        use Fate::{Empty, Err, FlushFailed, InPlace, Late, Lost, Taken};
        let mut fates = vec![Fate::Ok];
        // Which way a plain create goes is the server's arguments' to say.
        if matches!(work, Work::Build { name: Some(_), .. }) {
            fates.push(InPlace);
        }
        if errors == 0 {
            return fates;
        }
        fates.extend_from_slice(match work {
            Work::Lookup { .. } => &[],
            // In place: taken back with nothing left, the flush, or the name
            // made by something else.
            Work::Build { name: Some(_), .. } => &[Err, FlushFailed, Taken],
            Work::Build { .. } | Work::OpenFile { .. } | Work::Read { .. } | Work::List { .. } => {
                &[Err]
            }
            Work::Publish { .. } | Work::Link { .. } | Work::Rename { .. } => {
                &[Err, Late, FlushFailed]
            }
            Work::Remove { .. }
            | Work::Discard { .. }
            | Work::Undo(_)
            | Work::Record { .. }
            | Work::Confirm { .. }
            | Work::Expire { .. } => &[Err, FlushFailed],
            Work::OpenData { truncate: true, .. } | Work::SetAttr { size: true, .. } => {
                &[Err, Late, FlushFailed]
            }
            Work::OpenData { .. } => &[Err],
            Work::SetAttr { .. } => &[Err, FlushFailed],
            Work::Write { sync: false, .. } => &[Err, Lost, Empty],
            Work::Write { .. } => &[Err, FlushFailed],
            Work::Flush { .. } => &[FlushFailed],
        });
        fates
    }
}
