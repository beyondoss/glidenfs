//! Replay after a server restart, over every crash point of a short log: the
//! folder survives up to the mark and at most the next name change.
#![allow(
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic,
    reason = "a fixed log and its indices; a bad replay fails the test"
)]
use std::collections::{BTreeMap, BTreeSet};

use glidenfs_kernels::ownership::redo::{
    Class, Name, Redo, Replay, Touch, batch_end, step,
};
use glidenfs_kernels::ownership::{NodeId, Position};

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

/// What an entry is about, as `batch_end` sees it.
fn touch(op: Op) -> Touch {
    let name = |name: &str| Name {
        folder: NodeId(1),
        name: u64::from(name.as_bytes()[0]),
    };
    let (class, names, objects) = match op {
        Op::Create(id, to) => (Class::Names, vec![name(to)], vec![NodeId(u64::from(id))]),
        Op::Write(id, _) => (Class::Data, vec![], vec![NodeId(u64::from(id))]),
        Op::Rename(from, to) => (Class::Names, vec![name(from), name(to)], vec![]),
        Op::Remove(gone) => (Class::Names, vec![name(gone)], vec![]),
    };
    Touch {
        class,
        names,
        objects,
    }
}

/// The server's disk: what is on it and the last mark.
#[derive(Clone)]
struct Disk {
    fs: Fs,
    /// Name changes on it, and whether each was made.
    made: [bool; OPS.len()],
    mark: usize,
}

/// Run from the mark and stop after `stop` entries: a crash there. A batch is
/// marked once all of it has run, unless the crash took that mark too.
fn replay(disk: &mut Disk, stop: usize, marked: bool) {
    let log: Vec<Touch> = OPS.into_iter().map(touch).collect();
    let mut end = batch_end(&log, disk.mark);
    let mut replay = Replay::From {
        mark: Position(disk.mark as u64),
        end: Position(end as u64),
    };
    for (i, op) in OPS.iter().enumerate().take(stop).skip(disk.mark) {
        if i == end {
            disk.mark = end;
            end = batch_end(&log, end);
        }
        let (next, redo) = step(replay, op.class(), Position(i as u64 + 1));
        replay = next;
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
            }
            other => panic!("{other:?}"),
        }
    }
    if stop >= end && (stop < OPS.len() || marked) {
        disk.mark = end.min(stop);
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
