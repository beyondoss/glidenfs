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
    Cause, Class, Did, Looked, Name, Reached, Redo, Replay, Shows, Touch, batch_end, done,
    postpone, step,
};
use glidenfs_kernels::ownership::{NodeId, Position};

/// One entry against objects and their names.
#[derive(Clone, Copy)]
enum Op {
    Create(u8, &'static str),
    Write(u8, usize),
    Rename(&'static str, &'static str),
    Remove(&'static str),
    Link(u8, &'static str),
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
                if let Some(over) = fs.names.insert(to, id)
                    && !fs.names.values().any(|held| *held == over)
                {
                    fs.data.remove(&over);
                }
            }
            Op::Remove(name) => {
                let id = fs.names.remove(name).expect("removed twice");
                if !fs.names.values().any(|held| *held == id) {
                    fs.data.remove(&id);
                }
            }
            Op::Link(id, name) => {
                assert_eq!(fs.names.insert(name, id), None, "linked twice");
            }
        }
    }

    /// What a repeat finds, and the object that `before` says it is about.
    fn looked(self, fs: &Fs, before: &Fs) -> Option<Looked> {
        let shows = |name: &str, id: u8| match fs.names.get(name) {
            None => Shows::Nothing,
            Some(held) if *held == id => Shows::Ours,
            Some(_) => Shows::Other,
        };
        Some(match self {
            Op::Create(id, name) | Op::Link(id, name) => Looked::Made(shows(name, id)),
            Op::Remove(name) => Looked::Removed(shows(name, before.names[name])),
            Op::Rename(from, to) => Looked::Moved {
                from: shows(from, before.names[from]),
                to: shows(to, before.names[from]),
            },
            Op::Write(..) => return None,
        })
    }
}

/// An object written and then removed, one renamed over another and one onto
/// a name just freed, a second name, and a name used again.
const OPS: [Op; 13] = [
    Op::Create(1, "a"),
    Op::Write(1, 0),
    Op::Create(2, "b"),
    Op::Write(2, 0),
    Op::Rename("a", "b"),
    Op::Write(1, 1),
    Op::Link(1, "c"),
    Op::Remove("b"),
    Op::Create(3, "a"),
    Op::Write(3, 0),
    Op::Rename("c", "b"),
    Op::Remove("a"),
    Op::Rename("b", "a"),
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
        Op::Link(id, to) => (Class::Names, vec![name(to)], vec![NodeId(u64::from(id))]),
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
            (Class::Names, Redo::Run) => op.run(&mut disk.fs),
            (Class::Names, Redo::Check) => {
                let mut before = Fs::default();
                OPS[..i].iter().for_each(|op| op.run(&mut before));
                match done(op.looked(&disk.fs, &before).expect("a name change")) {
                    Did::Run => op.run(&mut disk.fs),
                    Did::Done => {}
                    Did::Stranger => panic!("entry {i}: {:?}", disk.fs),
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

/// A name that shows somebody else's object is never taken as this entry's
/// work, nor changed.
#[test]
fn a_strangers_object_is_neither_done_nor_changed() {
    for looked in [
        Looked::Made(Shows::Other),
        Looked::Removed(Shows::Other),
        Looked::Moved {
            from: Shows::Other,
            to: Shows::Nothing,
        },
        Looked::Moved {
            from: Shows::Nothing,
            to: Shows::Other,
        },
        Looked::Moved {
            from: Shows::Nothing,
            to: Shows::Nothing,
        },
    ] {
        assert_eq!(done(looked), Did::Stranger, "{looked:?}");
    }
}

/// A change that stopped for the machine's trouble is told to run again only
/// where running it once more ends as running it once: data always (the same
/// writes in the same order), a name change only before its effect. Any other
/// cause ends the owner. `mut_ownership_postpone_names_part` and
/// `mut_ownership_postpone_final` turn this red.
#[test]
fn only_what_runs_again_the_same_is_postponed() {
    for class in [Class::Data, Class::Names] {
        for cause in [Cause::Passing, Cause::Final] {
            for reached in [Reached::Nothing, Reached::Part] {
                let again = cause == Cause::Passing
                    && (class == Class::Data || reached == Reached::Nothing);
                assert_eq!(
                    postpone(class, cause, reached),
                    again,
                    "{class:?} {cause:?} {reached:?}"
                );
            }
        }
    }
}
