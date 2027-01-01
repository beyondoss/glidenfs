//! One local disk, and what it answers: the whole of what programs were promised.

use super::{FOLDERS, MACHINES, NAMES, Op, Outcome};
use std::collections::{BTreeMap, BTreeSet};

const ALL: usize = (FOLDERS * NAMES) as usize;

/// A file's number on this disk.
type File = u8;

#[derive(Clone, PartialEq, Eq, Hash, Default)]
struct Data {
    blocks: Vec<u64>,
    links: u8,
}

#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Disk {
    names: [Option<File>; ALL],
    files: Vec<Data>,
    /// What each machine calls a file.
    nodes: BTreeMap<(u8, u64), File>,
    /// The file of each open, and whether its writes go to the end.
    opens: BTreeMap<u64, (File, bool)>,
    /// Which program made each open.
    by: BTreeMap<u64, u8>,
    /// The opens a copy's original made: the server has them for the original, until its lease runs out.
    unheld: BTreeSet<u64>,
    /// The machine that took each file's last name.
    gone: BTreeMap<File, u8>,
    /// Bits of blocks each program has locked shared and exclusive.
    locks: BTreeMap<(File, u8), (u8, u8)>,
    /// Locks a copy's original took, which the server keeps until its lease runs out: whether another is refused them is not said.
    left: BTreeMap<(File, u8), (u8, u8)>,
    /// The files whose opens a program may have lost with its locks.
    lost: BTreeSet<(u8, File)>,
}

fn bits(from: u8, to: u8) -> u8 {
    (from..to.max(from + 1)).fold(0, |b, n| b | 1 << n)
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

    fn unlink(&mut self, machine: u8, name: u8) {
        if let Some(file) = self.names[usize::from(name)].take() {
            self.files[usize::from(file)].links -= 1;
            if self.files[usize::from(file)].links == 0 {
                self.gone.insert(file, machine % MACHINES);
            }
        }
    }

    /// Whether another machine removed the file of `open` while the server may not have had it for the copy `program` is in.
    pub fn taken(&self, program: u8, open: u64) -> bool {
        self.unheld.contains(&open)
            && self.opens.get(&open).is_some_and(|(file, _)| self.gone.get(file).is_some_and(|by| *by != program % MACHINES))
            && self.unnamed(open)
    }

    pub fn appends(&self, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|o| o.1)
    }

    /// Whether `open` is of a file no name leads to.
    pub fn unnamed(&self, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|(file, _)| self.files[usize::from(*file)].links == 0)
    }

    /// Whether `program` may have lost `open`.
    pub fn lost(&self, program: u8, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|(file, _)| self.lost.contains(&(program, *file)))
    }

    /// Whether `program` holds a lock on the file of `open`.
    pub fn locked(&self, program: u8, open: u64) -> bool {
        self.opens.get(&open).is_some_and(|(file, _)| self.locks.contains_key(&(*file, program)))
    }

    /// `op` done, whoever was told what. False: it could not be.
    pub fn done(&mut self, machine: u8, program: u8, id: u64, op: Op) -> bool {
        match op {
            // The file is there, if it is new, and nobody has it open by this.
            Op::Create { name, exclusive, .. } => {
                let there = self.names[usize::from(name)].is_some();
                if !there {
                    self.files.push(Data { blocks: Vec::new(), links: 1 });
                    self.names[usize::from(name)] = Some((self.files.len() - 1) as File);
                }
                !(there && exclusive)
            }
            _ => self.answers(machine, program, id, op, Outcome::Ok),
        }
    }

    /// The names of `folder`, as [`Outcome::Names`] has them.
    pub fn list(&self, folder: u8) -> u8 {
        let first = usize::from(folder * NAMES);
        (0..usize::from(NAMES)).filter(|n| self.names[first + n].is_some()).fold(0, |all, n| all | 1 << n)
    }

    /// Whether the disk could have answered `op` so now; if it could, `op` is done. `id` names an open it makes.
    pub fn answers(&mut self, machine: u8, program: u8, id: u64, op: Op, outcome: Outcome) -> bool {
        // A file without a name is there only for who has it open.
        let gone = |disk: &Self, node: u64| match disk.nodes.get(&(machine, node)) {
            Some(file) => disk.files[usize::from(*file)].links == 0,
            None => false,
        };
        match (op, outcome) {
            // No name this disk keeps changes.
            (Op::Fold { .. }, _) => true,
            (
                Op::Open { node, .. } | Op::Size { open: None, node } | Op::Link { node, .. },
                Outcome::Errno(libc_errno::ESTALE | libc_errno::ENOENT),
            ) => gone(self, node),
            (Op::Lookup { name }, Outcome::Errno(libc_errno::ENOENT)) => self.names[usize::from(name)].is_none(),
            (Op::Lookup { name }, Outcome::Node(node)) => self.names[usize::from(name)].is_some_and(|file| self.named(machine, node, file)),
            (Op::Open { node, append }, Outcome::Ok) => {
                let Some(file) = self.nodes.get(&(machine, node)) else { return false };
                self.opens.insert(id, (*file, append));
                self.by.insert(id, program);
                true
            }
            (Op::Create { name, exclusive: true, .. }, Outcome::Errno(libc_errno::EEXIST)) => self.names[usize::from(name)].is_some(),
            (Op::Create { name, exclusive, append }, Outcome::Node(node)) => {
                let file = match self.names[usize::from(name)] {
                    Some(_) if exclusive => return false,
                    Some(file) => file,
                    None => {
                        self.files.push(Data { blocks: Vec::new(), links: 1 });
                        let file = (self.files.len() - 1) as File;
                        self.names[usize::from(name)] = Some(file);
                        file
                    }
                };
                self.opens.insert(id, (file, append));
                self.by.insert(id, program);
                self.named(machine, node, file)
            }
            (Op::Close { open }, Outcome::Ok) => self.opens.remove(&open).is_some(),
            (Op::Flush { open }, Outcome::Ok) => {
                let Some((file, _)) = self.opens.get(&open) else { return false };
                self.locks.remove(&(*file, program));
                true
            }
            (Op::Write { open, block, tag }, Outcome::Ok) => {
                let append = self.opens.get(&open).is_some_and(|o| o.1);
                let Some(data) = self.data(open) else { return false };
                let at = if append { data.blocks.len() } else { usize::from(block) };
                if data.blocks.len() <= at {
                    data.blocks.resize(at + 1, 0);
                }
                data.blocks[at] = tag;
                true
            }
            (Op::Read { open, block }, Outcome::Value(_) | Outcome::End) => {
                let Some(data) = self.data(open) else { return false };
                outcome == data.blocks.get(usize::from(block)).map_or(Outcome::End, |v| Outcome::Value(*v))
            }
            (Op::Fsync { open }, Outcome::Ok) => self.opens.contains_key(&open),
            (Op::Size { open, node }, Outcome::Size { blocks, links }) => {
                let file = match open {
                    Some(open) => self.opens.get(&open).map(|o| o.0),
                    None => self.nodes.get(&(machine, node)).copied(),
                };
                file.is_some_and(|f| {
                    let data = &self.files[usize::from(f)];
                    (data.blocks.len() as u64, u32::from(data.links)) == (blocks, links)
                })
            }
            (Op::Resize { open, blocks }, Outcome::Ok) => {
                let Some(data) = self.data(open) else { return false };
                data.blocks.resize(usize::from(blocks), 0);
                true
            }
            (Op::Lock { open, from, to, exclusive, wait }, _) => {
                let Some((file, _)) = self.opens.get(&open).copied() else { return false };
                let want = bits(from, to);
                let held = |(&(f, p), &(shared, alone)): (&(File, u8), &(u8, u8))| {
                    f == file && p != program && (alone | if exclusive { shared } else { 0 }) & want != 0
                };
                let taken = self.locks.iter().any(held);
                let may_be_taken = self.left.iter().any(|(&(f, _), &(shared, alone))| f == file && (alone | if exclusive { shared } else { 0 }) & want != 0);
                match outcome {
                    Outcome::Errno(libc_errno::EAGAIN | libc_errno::EACCES) => !wait && (taken || may_be_taken),
                    Outcome::Ok if !taken => {
                        let (shared, alone) = self.locks.entry((file, program)).or_default();
                        (*shared, *alone) = if exclusive { (*shared & !want, *alone | want) } else { (*shared | want, *alone & !want) };
                        true
                    }
                    _ => false,
                }
            }
            (Op::Unlock { open, from, to }, Outcome::Ok) => {
                let Some((file, _)) = self.opens.get(&open).copied() else { return false };
                if let Some((shared, alone)) = self.locks.get_mut(&(file, program)) {
                    (*shared, *alone) = (*shared & !bits(from, to), *alone & !bits(from, to));
                    if *shared | *alone == 0 {
                        self.locks.remove(&(file, program));
                    }
                }
                true
            }
            (Op::Gone, Outcome::Ok) => {
                self.locks.retain(|(_, of), _| *of != program);
                true
            }
            (Op::Copied, Outcome::Ok) => {
                self.unheld.extend(self.by.iter().filter(|(_, of)| **of == program).map(|(open, _)| *open));
                for ((file, of), held) in std::mem::take(&mut self.locks) {
                    if of == program {
                        self.left.insert((file, of), held);
                        self.lost.insert((of, file));
                    } else {
                        self.locks.insert((file, of), held);
                    }
                }
                true
            }
            (Op::Unlink { name } | Op::Rename { name, .. }, Outcome::Errno(libc_errno::ENOENT)) => self.names[usize::from(name)].is_none(),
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
            (Op::Link { name, .. }, Outcome::Errno(libc_errno::EEXIST)) => self.names[usize::from(name)].is_some(),
            (Op::Link { node, name }, Outcome::Ok) => {
                let Some(&file) = self.nodes.get(&(machine, node)) else { return false };
                if self.names[usize::from(name)].is_some() || self.files[usize::from(file)].links == 0 {
                    return false;
                }
                self.files[usize::from(file)].links += 1;
                self.names[usize::from(name)] = Some(file);
                true
            }
            _ => false,
        }
    }
}

/// Linux's numbers.
pub mod libc_errno {
    pub const ENOENT: i32 = 2;
    pub const EAGAIN: i32 = 11;
    pub const EACCES: i32 = 13;
    pub const EEXIST: i32 = 17;
    pub const ESTALE: i32 = 116;
}
