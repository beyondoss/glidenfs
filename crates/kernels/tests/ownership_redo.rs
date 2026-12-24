//! Replay after a server restart, over every crash point of a short log: the
//! folder survives up to the mark and at most the next name change.
#![allow(
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic,
    reason = "a fixed log and its indices; a bad replay fails the test"
)]
use std::collections::{BTreeMap, BTreeSet};

use glidenfs_kernels::ownership::redo::{Class, Redo, Replay, step};

/// Name changes that would differ if one were made twice or left out, with
/// writes between them.
const LOG: [Class; 6] = [
    Class::Names,
    Class::Data,
    Class::Names,
    Class::Names,
    Class::Data,
    Class::Names,
];

#[test]
fn every_name_change_is_made_exactly_once() {
    let names: Vec<usize> = (0..LOG.len()).filter(|&i| LOG[i] == Class::Names).collect();
    // `marked` name changes have their mark; `ahead` one more was made
    // without it.
    for marked in 0..=names.len() {
        for ahead in [false, true] {
            if ahead && marked == names.len() {
                continue;
            }
            let survived = marked + usize::from(ahead);
            let mut made = [0; LOG.len()];
            for &i in &names[..survived] {
                made[i] = 1;
            }
            let mark = names[..marked].last().map_or(0, |&i| i as u64 + 1);
            let mut replay = Replay::From { mark };
            for (i, &class) in LOG.iter().enumerate() {
                let (next, redo) = step(replay, class, i as u64 + 1);
                replay = next;
                if class == Class::Names {
                    let done = made[i] == 1;
                    if redo == Redo::Run || redo == Redo::Check && !done {
                        made[i] += 1;
                    }
                } else {
                    assert!(matches!(redo, Redo::Run | Redo::RunIfThere));
                }
            }
            for &i in &names {
                assert_eq!(made[i], 1, "entry {i}, {marked} marked, ahead {ahead}");
            }
        }
    }
}

/// One entry against objects and their names.
#[derive(Clone, Copy)]
enum Op {
    Create(u8, &'static str),
    Write(u8, usize),
    Rename(&'static str, &'static str),
    Remove(&'static str),
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
struct Fs {
    names: BTreeMap<&'static str, u8>,
    /// What each object holds: the offsets written.
    data: BTreeMap<u8, BTreeSet<usize>>,
}

impl Op {
    fn class(self) -> Class {
        match self {
            Op::Write(..) => Class::Data,
            _ => Class::Names,
        }
    }

    fn run(self, fs: &mut Fs) {
        match self {
            Op::Create(id, name) => {
                fs.names.insert(name, id);
                fs.data.entry(id).or_default();
            }
            Op::Write(id, offset) => {
                fs.data
                    .get_mut(&id)
                    .expect("written after removal")
                    .insert(offset);
            }
            Op::Rename(from, to) => {
                let id = fs.names.remove(from).expect("renamed twice");
                if let Some(over) = fs.names.insert(to, id) {
                    fs.data.remove(&over);
                }
            }
            Op::Remove(name) => {
                let id = fs.names.remove(name).expect("removed twice");
                fs.data.remove(&id);
            }
        }
    }
}

/// An object written and then removed, one renamed over another, and a name
/// used again.
const OPS: [Op; 9] = [
    Op::Create(1, "a"),
    Op::Write(1, 0),
    Op::Create(2, "b"),
    Op::Write(2, 0),
    Op::Rename("a", "b"),
    Op::Write(1, 1),
    Op::Remove("b"),
    Op::Create(3, "a"),
    Op::Write(3, 0),
];

/// The server's disk: what is on it and the last mark.
#[derive(Clone)]
struct Disk {
    fs: Fs,
    /// Name changes on it, and whether each was made.
    made: [bool; OPS.len()],
    mark: u64,
}

/// Replay from the holder's first position and stop after `stop` entries, the
/// last of them with or without its mark: a crash there.
fn replay(disk: &mut Disk, stop: usize, marked: bool) {
    let mut replay = Replay::From { mark: disk.mark };
    for (i, op) in OPS.iter().enumerate().take(stop) {
        let (next, redo) = step(replay, op.class(), i as u64 + 1);
        replay = next;
        let last = i + 1 == stop;
        match (op.class(), redo) {
            (Class::Data, Redo::RunIfThere | Redo::Run) => {
                if let Op::Write(id, _) = *op
                    && disk.fs.data.contains_key(&id)
                {
                    op.run(&mut disk.fs);
                }
            }
            (Class::Names, Redo::Skip) => {}
            (Class::Names, Redo::Run | Redo::Check) => {
                if redo == Redo::Run || !disk.made[i] {
                    op.run(&mut disk.fs);
                    disk.made[i] = true;
                }
                // Marked even if it was found made: two unmarked name changes
                // could not be told apart.
                if !last || marked {
                    disk.mark = i as u64 + 1;
                }
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn replay_survives_a_second_crash_and_removed_objects() {
    let mut want = Fs::default();
    for op in OPS {
        op.run(&mut want);
    }
    for first in 0..=OPS.len() {
        for first_marked in [false, true] {
            for second in 0..=OPS.len() {
                for second_marked in [false, true] {
                    let mut disk = Disk {
                        fs: Fs::default(),
                        made: [false; OPS.len()],
                        mark: 0,
                    };
                    // The first run is a replay with no mark.
                    replay(&mut disk, first, first_marked);
                    replay(&mut disk, second, second_marked);
                    replay(&mut disk, OPS.len(), true);
                    assert_eq!(
                        disk.fs, want,
                        "crashes after {first} ({first_marked}) and {second} ({second_marked})"
                    );
                }
            }
        }
    }
}
