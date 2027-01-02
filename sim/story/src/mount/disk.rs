//! One local disk, and what it answers: the whole of what programs were promised. The answers that refuse are those of POSIX and of
//! ARCHITECTURE.md ("What a holder answers that the server could refuse", "Record locks"), the same lent or not.

use super::{LockBy, Entry, FOLDERS, IDS, Id, MACHINES, MODES, NAMES, Op, Outcome, Set, Special, Way};
use std::collections::{BTreeMap, BTreeSet};

const ALL: usize = (FOLDERS * NAMES) as usize;
/// Blocks in a page of the server's file system.
const PAGE: u32 = 512;
const REGULAR: u32 = 0o100_000;
const SYMLINK: u32 = 0o120_000;
const FIFO: u32 = 0o010_000;
const SOCKET: u32 = 0o140_000;
const KIND: u32 = 0o170_000;
/// A program's process id, as the kernel sends it.
pub const PID: u32 = 100;

/// A file's number on this disk.
type File = u8;

#[derive(Clone, PartialEq, Eq, Hash, Default)]
struct Data {
    mode: u32,
    uid: u32,
    gid: u32,
    /// The length in blocks.
    len: u32,
    /// The blocks that are not zero, `from..to` of one tag each, in order.
    runs: Vec<(u32, u32, u64)>,
    /// The pages every write of it touched, each counted again.
    pages: u32,
    /// A symlink's target, by the call that made it.
    target: u64,
    links: u8,
}

impl Data {
    fn new(mode: u32) -> Self {
        Self { mode, links: 1, ..Self::default() }
    }

    fn regular(&self) -> bool {
        self.mode & KIND == REGULAR
    }

    fn length(&self) -> u64 {
        u64::from(if self.mode & KIND == SYMLINK { 1 } else { self.len })
    }

    /// Takes the runs of `from..to` out, and returns where what follows them begins.
    fn cut(&mut self, from: u32, to: u32) -> usize {
        let mut kept = Vec::with_capacity(self.runs.len() + 2);
        let mut at = 0;
        for &(a, b, tag) in &self.runs {
            if a < from {
                kept.push((a, b.min(from), tag));
                at = kept.len();
            }
            if b > to {
                kept.push((a.max(to), b, tag));
            }
        }
        self.runs = kept;
        at
    }

    fn write(&mut self, from: u32, blocks: u32, tag: u64) {
        let to = from + blocks;
        let at = self.cut(from, to);
        self.runs.insert(at, (from, to, tag));
        self.len = self.len.max(to);
        self.pages += (to - 1) / PAGE - from / PAGE + 1;
    }

    fn read(&self, block: u32) -> Outcome {
        if block >= self.len {
            return Outcome::End;
        }
        Outcome::Value(self.runs.iter().find(|r| (r.0..r.1).contains(&block)).map_or(0, |r| r.2))
    }

    fn resize(&mut self, len: u32) {
        self.cut(len, u32::MAX);
        self.len = len;
    }

    /// Whether the file can take so many sectors: at least those of the bytes it has, and at most a page for each one a write touched, never
    /// past its length (ARCHITECTURE.md, "Holes of a lent file": "exact for a file with no hole and for what is written past the end"). Two
    /// pages more for what the server's file system keeps of its own.
    fn takes(&self, sectors: u64) -> bool {
        let data: u64 = self.runs.iter().map(|r| u64::from(r.1 - r.0)).sum();
        let most = self.pages.min(self.len.div_ceil(PAGE)) + 2;
        (data * 8).div_ceil(512) <= sectors && sectors <= u64::from(most) * 8
    }
}

/// Whose a lock is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
enum Owner {
    Program(u8),
    Open(u64),
}

/// A wait for a lock that was out while another call was.
#[derive(Clone, Copy, Debug)]
pub struct Wait {
    pub program: u8,
    pub open: u64,
    pub from: u8,
    pub to: u8,
    pub exclusive: bool,
    pub by: LockBy,
}

/// What of the rest of the history an answer depends on.
#[derive(Default)]
pub struct Around {
    /// The waits out meanwhile, if this call was refused for a circle of them.
    pub waiting: Vec<Wait>,
    /// A client that may have known who took a lock has been replaced since (ARCHITECTURE.md: "so does one taken before a restart of the
    /// client's process").
    pub restarted: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Disk {
    names: [Option<File>; ALL],
    files: Vec<Data>,
    /// What each machine calls a file.
    nodes: BTreeMap<(u8, u64), File>,
    /// The file of each open, and whether its writes go to the end.
    opens: BTreeMap<u64, (File, bool)>,
    /// The file every open was ever of: a handle names it still.
    handles: BTreeMap<u64, File>,
    /// Which program made each open.
    by: BTreeMap<u64, u8>,
    /// The opens a copy's original made: the server has them for the original, until its lease runs out.
    unheld: BTreeSet<u64>,
    /// The machine that took each file's last name.
    gone: BTreeMap<File, u8>,
    /// Bits of blocks each owner has locked shared and exclusive; the last bit is all past the blocks.
    locks: BTreeMap<(File, Owner), (u8, u8)>,
    /// Locks a copy's original took, which the server keeps until its lease runs out: whether another is refused them is not said.
    left: BTreeMap<(File, Owner), (u8, u8)>,
    /// The files whose opens a program may have lost with its locks.
    lost: BTreeSet<(u8, File)>,
    /// A burst did not end well: what it made may be there.
    burst_left: bool,
}

fn bits(from: u8, to: u8) -> u8 {
    (from..to.max(from + 1)).fold(0, |b, n| b | 1 << n)
}

/// A lock's bits, of the shared and the exclusive ones, that are in the way of `want`.
fn against(held: (u8, u8), want: u8, exclusive: bool) -> bool {
    (held.1 | if exclusive { held.0 } else { 0 }) & want != 0
}

impl Disk {
    /// `file` is `node` on `machine` from now on, and nothing else is.
    fn named(&mut self, machine: u8, node: u64, file: File) -> bool {
        let known = *self.nodes.entry((machine, node)).or_insert(file);
        known == file
    }

    fn data(&mut self, open: u64) -> Option<&mut Data> {
        let (file, _) = *self.opens.get(&open)?;
        self.files.get_mut(usize::from(file))
    }

    fn of(&self, machine: u8, node: u64) -> Option<&Data> {
        self.nodes.get(&(machine, node)).map(|file| &self.files[usize::from(*file)])
    }

    fn unlink(&mut self, machine: u8, name: u8) {
        if let Some(file) = self.names[usize::from(name)].take() {
            let data = &mut self.files[usize::from(file)];
            data.links -= 1;
            if data.links == 0 {
                self.gone.insert(file, machine);
            }
        }
    }

    /// Whether another machine took the last name of the file of an open that a copy took from its original: the copy opens again only what it
    /// still finds.
    pub fn taken(&self, program: u8, open: u64) -> bool {
        self.unheld.contains(&open)
            && self.opens.get(&open).is_some_and(|(file, _)| self.gone.get(file).is_some_and(|by| by % MACHINES != program % MACHINES))
    }

    pub fn lost(&self, program: u8, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|(file, _)| self.lost.contains(&(program, *file)))
    }

    /// Whether who has `open` holds a lock of its file.
    pub fn locked(&self, program: u8, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|(file, _)| {
            [Owner::Program(program), Owner::Open(open)].into_iter().any(|o| self.locks.contains_key(&(*file, o)))
        })
    }

    pub fn appends(&self, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|o| o.1)
    }

    /// Whether `open`'s file has no name left.
    pub fn unnamed(&self, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|(file, _)| self.files[usize::from(*file)].links == 0)
    }

    /// What this disk holds of the file `op` is of, for who reads a failure.
    pub fn knows(&self, machine: u8, op: Op) -> String {
        let file = match op {
            Op::Size { open: Some(open), .. } | Op::Read { open, .. } | Op::TestLock { open, .. } | Op::Lock { open, .. } => {
                self.opens.get(&open).map(|o| o.0)
            }
            Op::Size { open: None, node } | Op::Link { node, .. } | Op::SetAttr { node, .. } | Op::Readlink { node } => {
                self.nodes.get(&(machine, node)).copied()
            }
            Op::Lookup { name } => self.names[usize::from(name)],
            _ => None,
        };
        file.map_or_else(String::new, |file| {
            let data = &self.files[usize::from(file)];
            let locks: Vec<_> = self.locks.iter().filter(|k| k.0.0 == file).collect();
            format!(
                "; file {file} of the disk: mode {:o} of {}:{}, {} names, {} blocks {:?}, {} pages written, locks {locks:?}",
                data.mode, data.uid, data.gid, data.links, data.len, data.runs, data.pages
            )
        })
    }

    /// `op` done, whoever was told what. False: it could not be.
    pub fn done(&mut self, machine: u8, program: u8, id: u64, op: Op) -> bool {
        match op {
            // The file is there, if it is new, and nobody has it open by this.
            Op::Create { name, exclusive, .. } => {
                let there = self.names[usize::from(name)].is_some();
                if !there {
                    self.make(name, Data::new(REGULAR | 0o600));
                }
                !(there && exclusive)
            }
            // How far it got is not said.
            Op::Burst { .. } => {
                self.burst_left = true;
                true
            }
            _ => self.answers(machine, program, id, op, Outcome::Ok, &Around::default()),
        }
    }

    fn make(&mut self, name: u8, data: Data) -> File {
        self.files.push(data);
        let file = (self.files.len() - 1) as File;
        self.names[usize::from(name)] = Some(file);
        file
    }

    /// The names of `folder`, as [`Outcome::Names`] has them.
    pub fn list(&self, folder: u8) -> u8 {
        let first = usize::from(folder * NAMES);
        (0..usize::from(NAMES)).filter(|n| self.names[first + n].is_some()).fold(0, |all, n| all | 1 << n)
    }

    fn opened(&mut self, id: u64, program: u8, file: File, append: bool) {
        self.opens.insert(id, (file, append));
        self.handles.insert(id, file);
        self.by.insert(id, program);
    }

    /// Whether a wait of `me` for `want` of `file` closes a circle: someone in its way waits, directly or by others, for a lock `me` holds.
    /// `flock` waits are not looked into.
    fn circle(&self, file: File, me: Owner, want: u8, exclusive: bool, waiting: &[Wait]) -> bool {
        let in_the_way = |file: File, not: Owner, want: u8, exclusive: bool| {
            self.locks.iter().filter(move |&(&(f, o), &held)| f == file && o != not && against(held, want, exclusive)).map(|(k, _)| k.1)
        };
        let mut next: Vec<Owner> = in_the_way(file, me, want, exclusive).collect();
        let mut seen = BTreeSet::new();
        while let Some(holder) = next.pop() {
            if holder == me {
                return true;
            }
            if !seen.insert(holder) {
                continue;
            }
            for wait in waiting.iter().filter(|w| w.by != LockBy::Flock) {
                let owner = if wait.by == LockBy::Program { Owner::Program(wait.program) } else { Owner::Open(wait.open) };
                if let (true, Some(&(file, _))) = (owner == holder, self.opens.get(&wait.open)) {
                    next.extend(in_the_way(file, owner, bits(wait.from, wait.to), wait.exclusive));
                }
            }
        }
        false
    }

    /// Whether `F_GETLK` could name this: the lowest lock in the way, touching runs of one kind joined; those of the asker's own machine
    /// first, with the process that took them (ARCHITECTURE.md, "Record locks").
    fn names_lock(&self, file: File, program: u8, want: u8, exclusive: bool, outcome: Outcome, around: &Around) -> bool {
        if self.left.keys().any(|k| k.0 == file) {
            return true;
        }
        let mut found: Vec<(bool, u8, u8, bool, Owner)> = Vec::new();
        for (&(f, owner), &(shared, alone)) in &self.locks {
            if f != file || owner == Owner::Program(program) {
                continue;
            }
            let of = match owner {
                Owner::Program(p) => p,
                Owner::Open(open) => self.by.get(&open).copied().unwrap_or(u8::MAX),
            };
            let far = of % MACHINES != program % MACHINES;
            for (held, writes) in [(shared, false), (alone, true)] {
                let mut from = 0;
                while from < 8 {
                    let to = from + (held >> from).trailing_ones() as u8;
                    if to > from && bits(from, to) & want != 0 && (writes || exclusive) {
                        found.push((far, from, to, writes, owner));
                    }
                    from = to + 1;
                }
            }
        }
        let first = found.iter().map(|f| (f.0, f.1)).min();
        match outcome {
            Outcome::Ok => found.is_empty(),
            Outcome::Held { from, to, exclusive, pid } => found.iter().any(|&(far, a, b, writes, owner)| {
                let named = match owner {
                    _ if far => pid == 0,
                    Owner::Program(p) => pid == PID + u32::from(p) || around.restarted && pid == 0,
                    // Linux names no process for one of an open file; which this client names is not said.
                    Owner::Open(_) => true,
                };
                Some((far, a)) == first && (a, b, writes) == (from, to, exclusive) && named
            }),
            _ => false,
        }
    }

    /// Whether the disk could have answered `op` so now; if it could, `op` is done. `id` names an open it makes.
    pub fn answers(&mut self, machine: u8, program: u8, id: u64, op: Op, outcome: Outcome, around: &Around) -> bool {
        use libc_errno::{EACCES, EAGAIN, EDEADLK, EEXIST, EINVAL, ENAMETOOLONG, ENOENT, EPERM, ESTALE};
        // A file without a name is there only for who has it open.
        let gone = |disk: &Self, node: u64| disk.of(machine, node).is_some_and(|data| data.links == 0);
        match (op, outcome) {
            // No name this disk keeps changes.
            (Op::Fold { .. }, _) => true,
            (Op::Burst { .. }, Outcome::Ok) => true,
            (Op::Statfs | Op::FsyncFolder { .. }, Outcome::Ok) => true,
            // A user the volume has no id for: refused, as the server refuses it (ARCHITECTURE.md, "Who a request is").
            (Op::Outsider { .. } | Op::OutsiderList { .. }, Outcome::Errno(EACCES | EPERM)) => true,
            (
                Op::Open { node, .. } | Op::Size { open: None, node } | Op::Link { node, .. } | Op::SetAttr { node, .. } | Op::Readlink { node },
                Outcome::Errno(ESTALE | ENOENT),
            ) => gone(self, node),
            (Op::Lookup { name }, Outcome::Errno(ENOENT)) => self.names[usize::from(name)].is_none(),
            (Op::Lookup { name }, Outcome::Node(node)) => self.names[usize::from(name)].is_some_and(|file| self.named(machine, node, file)),
            (Op::Open { node, append }, Outcome::Ok) => {
                let Some(&file) = self.nodes.get(&(machine, node)) else { return false };
                self.opened(id, program, file, append);
                true
            }
            (Op::Create { name, exclusive: true, .. }, Outcome::Errno(EEXIST)) => self.names[usize::from(name)].is_some(),
            // No file is there to open: what a symlink or special file gives a CREATE that met one is not said.
            (Op::Create { name, .. }, Outcome::Errno(_)) => {
                self.names[usize::from(name)].is_some_and(|file| !self.files[usize::from(file)].regular())
            }
            (Op::Create { name, exclusive, append }, Outcome::Node(node)) => {
                let file = match self.names[usize::from(name)] {
                    Some(file) if exclusive || !self.files[usize::from(file)].regular() => return false,
                    Some(file) => file,
                    None => self.make(name, Data::new(REGULAR | 0o600)),
                };
                self.opened(id, program, file, append);
                self.named(machine, node, file)
            }
            (Op::Close { open }, Outcome::Ok) => {
                // The locks of the open file description end with it.
                self.locks.retain(|k, _| k.1 != Owner::Open(open));
                self.opens.remove(&open).is_some()
            }
            (Op::Flush { open }, Outcome::Ok) => {
                let Some(&(file, _)) = self.opens.get(&open) else { return false };
                self.locks.remove(&(file, Owner::Program(program)));
                true
            }
            (Op::Write { open, block, blocks, tag }, Outcome::Ok) => {
                let append = self.appends(open);
                let Some(data) = self.data(open) else { return false };
                let at = if append { data.len } else { block };
                data.write(at, blocks, tag);
                true
            }
            (Op::Read { open, block }, Outcome::Value(_) | Outcome::End) => {
                self.data(open).is_some_and(|data| outcome == data.read(block))
            }
            (Op::Fsync { open }, Outcome::Ok) => self.opens.contains_key(&open),
            (Op::Size { open, node }, Outcome::Attr { blocks, links, mode, uid, gid, sectors }) => {
                let file = match open {
                    Some(open) => self.opens.get(&open).map(|o| o.0),
                    None => self.nodes.get(&(machine, node)).copied(),
                };
                file.is_some_and(|f| {
                    let data = &self.files[usize::from(f)];
                    (data.length(), u32::from(data.links), data.mode, data.uid, data.gid) == (blocks, links, mode, uid, gid)
                        && (!data.regular() || data.takes(sectors))
                })
            }
            (Op::Resize { open, blocks }, Outcome::Ok) => {
                let Some(data) = self.data(open) else { return false };
                data.resize(u32::from(blocks));
                true
            }
            (Op::SetAttr { set: Set::Owner(Id::Outside) | Set::Group(Id::Outside), .. }, Outcome::Errno(EINVAL)) => true,
            (Op::SetAttr { node, set }, Outcome::Ok) => {
                let Some(&file) = self.nodes.get(&(machine, node)) else { return false };
                let data = &mut self.files[usize::from(file)];
                match set {
                    Set::Owner(id) if id.number() < IDS => data.uid = id.number(),
                    Set::Group(id) if id.number() < IDS => data.gid = id.number(),
                    Set::Owner(_) | Set::Group(_) => return false,
                    Set::Mode(n) => data.mode = data.mode & KIND | MODES[usize::from(n) % MODES.len()],
                    // No time can be judged: the simulation tells one constant for every time of every file.
                    Set::Times(_) => {}
                }
                true
            }
            (Op::Refused { long: true, .. }, Outcome::Errno(ENAMETOOLONG)) => true,
            (Op::Refused { way: None, long: false, .. }, Outcome::Errno(ENOENT | EINVAL)) => true,
            (Op::Refused { way: Some(_), long: false, .. }, Outcome::Errno(EINVAL)) => true,
            // What was to be renamed or linked went first.
            (Op::Refused { name, way: Some(Way::Rename | Way::Link), .. }, Outcome::Errno(ENOENT | ESTALE)) => {
                self.names[usize::from(name)].is_none()
            }
            (Op::Symlink { name } | Op::Mknod { name, .. }, Outcome::Errno(EEXIST)) => self.names[usize::from(name)].is_some(),
            (Op::Symlink { name }, Outcome::Ok) => {
                let there = self.names[usize::from(name)].is_some();
                if !there {
                    let mut data = Data::new(SYMLINK | 0o777);
                    data.target = id;
                    self.make(name, data);
                }
                !there
            }
            (Op::Mknod { node: Special::Device, .. }, Outcome::Errno(EPERM)) => true,
            (Op::Mknod { name, node }, Outcome::Ok) => {
                let mode = match node {
                    Special::Fifo => FIFO,
                    Special::Socket => SOCKET,
                    Special::Device => return false,
                };
                let there = self.names[usize::from(name)].is_some();
                if !there {
                    self.make(name, Data::new(mode | 0o600));
                }
                !there
            }
            (Op::Readlink { node }, Outcome::Value(target)) => self.of(machine, node).is_some_and(|data| data.target == target),
            (Op::ByHandle { node, got, stale }, outcome) => {
                let Some(&file) = self.handles.get(&got) else { return false };
                let removed = self.files[usize::from(file)].links == 0;
                match outcome {
                    Outcome::Ok => self.named(machine, node, file),
                    // A file with no name left is gone to its handle; and a handle may not outlive a mount that lent (ARCHITECTURE.md, "What
                    // this mount does not do").
                    Outcome::Errno(ESTALE | ENOENT) => removed || stale,
                    _ => false,
                }
            }
            (Op::TestLock { open, from, to, exclusive }, _) => {
                let Some(&(file, _)) = self.opens.get(&open) else { return false };
                self.names_lock(file, program, bits(from, to), exclusive, outcome, around)
            }
            (Op::Lock { open, from, to, exclusive, wait, by }, _) => {
                let Some(&(file, _)) = self.opens.get(&open) else { return false };
                let want = bits(from, to);
                let me = if by == LockBy::Program { Owner::Program(program) } else { Owner::Open(open) };
                let taken = self.locks.iter().any(|(&(f, o), &held)| f == file && o != me && against(held, want, exclusive));
                let may_be_taken = self.left.iter().any(|(&(f, _), &held)| f == file && against(held, want, exclusive));
                match outcome {
                    Outcome::Errno(EAGAIN | EACCES) => !wait && (taken || may_be_taken),
                    Outcome::Errno(EDEADLK) => wait && by != LockBy::Flock && self.circle(file, me, want, exclusive, &around.waiting),
                    Outcome::Ok if !taken => {
                        let (shared, alone) = self.locks.entry((file, me)).or_default();
                        (*shared, *alone) = if exclusive { (*shared & !want, *alone | want) } else { (*shared | want, *alone & !want) };
                        true
                    }
                    _ => false,
                }
            }
            (Op::Unlock { open, from, to, by }, Outcome::Ok) => {
                let Some(&(file, _)) = self.opens.get(&open) else { return false };
                let me = if by == LockBy::Program { Owner::Program(program) } else { Owner::Open(open) };
                if let Some((shared, alone)) = self.locks.get_mut(&(file, me)) {
                    (*shared, *alone) = (*shared & !bits(from, to), *alone & !bits(from, to));
                    if *shared | *alone == 0 {
                        self.locks.remove(&(file, me));
                    }
                }
                true
            }
            (Op::Gone, Outcome::Ok) => {
                let by = &self.by;
                self.locks.retain(|k, _| !theirs(by, k.1, program));
                true
            }
            (Op::Copied, Outcome::Ok) => {
                self.unheld.extend(self.by.iter().filter(|(_, of)| **of == program).map(|(open, _)| *open));
                for ((file, of), held) in std::mem::take(&mut self.locks) {
                    if theirs(&self.by, of, program) {
                        self.left.insert((file, of), held);
                        self.lost.insert((program, file));
                    } else {
                        self.locks.insert((file, of), held);
                    }
                }
                true
            }
            (Op::Unlink { name } | Op::Rename { name, .. }, Outcome::Errno(ENOENT)) => self.names[usize::from(name)].is_none(),
            (Op::Unlink { name }, Outcome::Ok) => {
                let there = self.names[usize::from(name)].is_some();
                self.unlink(machine, name);
                there
            }
            (Op::Rename { name, to }, Outcome::Ok) => {
                let Some(file) = self.names[usize::from(name)] else { return false };
                // Two names of one file: rename(2) does nothing, and says it did.
                if self.names[usize::from(to)] != Some(file) {
                    self.unlink(machine, to);
                    self.names[usize::from(name)] = None;
                    self.names[usize::from(to)] = Some(file);
                }
                true
            }
            (Op::Link { name, .. }, Outcome::Errno(EEXIST)) => self.names[usize::from(name)].is_some(),
            (Op::Link { node, name }, Outcome::Ok) => {
                let Some(&file) = self.nodes.get(&(machine, node)) else { return false };
                let data = &self.files[usize::from(file)];
                if self.names[usize::from(name)].is_some() || data.links == 0 {
                    return false;
                }
                self.files[usize::from(file)].links += 1;
                self.names[usize::from(name)] = Some(file);
                true
            }
            _ => false,
        }
    }

    /// The first difference between this disk and the server's, by rule `server-disk`: the names, and what each is. Names of the server's own
    /// are not in `entries`.
    pub fn differs(&self, entries: &[Entry]) -> Option<String> {
        let mut seen = [false; ALL];
        for entry in entries {
            let number = entry.name.strip_prefix('n').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < NAMES);
            let Some(number) = number else {
                // What `Fold` leaves, and what a burst that did not end well leaves.
                if matches!(entry.name.as_str(), "s" | "t") || self.burst_left && entry.name.starts_with('b') {
                    continue;
                }
                return Some(format!("d{} has a name nobody made: {entry:?}", entry.folder));
            };
            let name = usize::from(entry.folder * NAMES + number);
            seen[name] = true;
            let Some(file) = self.names[name] else { return Some(format!("d{}/{} should not be there: {entry:?}", entry.folder, entry.name)) };
            let data = &self.files[usize::from(file)];
            let same = (data.mode, data.uid, data.gid, u32::from(data.links)) == (entry.mode, entry.uid, entry.gid, entry.links)
                && match data.mode & KIND {
                    REGULAR => (data.len, joined(&data.runs)) == (entry.blocks, joined(&entry.runs)),
                    SYMLINK => entry.target == target(data.target),
                    _ => true,
                };
            if !same {
                return Some(format!(
                    "d{}/{} should be mode {:o} of {}:{}, {} names, {} blocks {:?}, target {}: {entry:?}",
                    entry.folder,
                    entry.name,
                    data.mode,
                    data.uid,
                    data.gid,
                    data.links,
                    data.len,
                    joined(&data.runs),
                    data.target
                ));
            }
        }
        (0..ALL)
            .find(|n| self.names[*n].is_some() && !seen[*n])
            .map(|n| format!("d{}/n{} is missing", n / usize::from(NAMES), n % usize::from(NAMES)))
    }
}

fn theirs(by: &BTreeMap<u64, u8>, owner: Owner, program: u8) -> bool {
    match owner {
        Owner::Program(p) => p == program,
        Owner::Open(open) => by.get(&open) == Some(&program),
    }
}

fn joined(runs: &[(u32, u32, u64)]) -> Vec<(u32, u32, u64)> {
    let mut out: Vec<(u32, u32, u64)> = Vec::new();
    for &(from, to, tag) in runs {
        match out.last_mut() {
            Some(last) if last.1 == from && last.2 == tag => last.1 = to,
            _ => out.push((from, to, tag)),
        }
    }
    out
}

/// The target of the symlink the call `id` made: eight bytes.
pub fn target(id: u64) -> String {
    format!("t{:07}", id % 10_000_000)
}

/// Linux's numbers.
pub mod libc_errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EINTR: i32 = 4;
    pub const EAGAIN: i32 = 11;
    pub const EACCES: i32 = 13;
    pub const EEXIST: i32 = 17;
    pub const EINVAL: i32 = 22;
    pub const EDEADLK: i32 = 35;
    pub const ENAMETOOLONG: i32 = 36;
    pub const ESTALE: i32 = 116;
}
